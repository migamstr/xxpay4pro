# xxpay4pro — Threat Model

Repository: `migamstr/xxpay4pro` (Java 8, Spring Boot + Spring Security + Dubbo 2.7.1 + MyBatis, Redis, MySQL, Layui SPA front ends). No infrastructure-as-code in this repo. The payment gateway module `xxpay-pay` and the write-off module are listed in `pom.xml`/README but **are not in this repository**; the owner says a separate repo exists (not yet connected), so gateway-side signing, channel callbacks and deployment are not covered here.

## 1. System overview and trust boundaries

| Component | Code | Exposure (owner-provided) |
|---|---|---|
| **Manage** (operator console) | `xxpay-manage` (port 8202) | VPN / internal only |
| **Agent portal** | `xxpay-agent` (8203) | Internet |
| **Merchant portal** | `xxpay-merchant` (8204) | Internet |
| **ISV portal** | `xxpay-isv` (8206) | Internet |
| **Member portal** (WeChat mini-program / H5 storefront) | `xxpay-member` (8207) | Internet |
| **Core services** (Dubbo providers, DAO, shared utils) | `xxpay-service`, `xxpay-core` | Internal (called over Dubbo via Zookeeper) |
| **Task** (reconciliation, settlement, bill files) | `xxpay-task` (8205) | Internal, single node |
| **Demos** | `demo/`, `sqlit-demo/` | Sample code; in scan scope (owner: scan everything) |

Trust boundaries: browser/mini-program → portal (JWT); portal → core services (Dubbo RPC, no per-call auth — any portal compromise reaches every service); payment center (`xxpay-pay`, external repo) → portal notify endpoints (MD5 signature); manage → merchant/agent/ISV "login as" hand-off (`/api/mgr_auth`).

## 2. Entry points and who can reach them

Each portal's `secruity/WebSecurityConfig.java` puts everything behind `anyRequest().authenticated()` except a `web.ignoring()` list (which bypasses Spring Security entirely):
- **All portals:** static files by extension (`/**/*.html|css|js|png|jpg…`), `/api/auth/**` (login, register, SMS, captcha, password reset), `/api/google_auth/**`, `/api/mgr_auth/**`.
- **Merchant:** `/api/payment/**` (incl. `/api/payment/notify` pay-center callback), `/api/paydemo/notify*`, `/api/notify/**`, `/api/order_advert/**`, `/xxv/**`, `/cash/**`, `/api/clientVersion/**`, `/update/download/**`, `/**/*.xls|mp4|svg|webp`, `/*.txt`.
- **Member:** `/api/payment/**`, `/api/notify/**`, `/api/mchGoods/**`, `/api/mchGoods_category/**`, storefront config APIs, `/**/*.html*`, `/**/*.txt`, `/**/*.xls`.
- **ISV:** `/api/wxCallback/**` (WeChat message push), `/api/wx_mini/miniGetQrcode`, `/*.txt`.
- **Manage:** `/sys_user/**`, `/api/notify/**` (incl. `/api/notify/sett` settlement transfer callback) — internal only.
- Authenticated: everything else, by a logged-in user of that portal.

## 3. Assets (owner: both groups equally critical)

1. **Money movement & balances:** merchant/agent balances, agentpay (代付) payouts (`mch/settlement/ctrl/AgentpayController`), settlement records & remit status (`manage/settlement`), recharge/refund, member balance & points, pay-channel parameters and keys (`PayPassage`/`AgpayPassage` configs).
2. **PII & card data:** merchant KYC and bank accounts, member phone numbers/openIds, bank card bins, ISV certificates (`uploadIsvCertRootDir`).
3. Credentials: JWT signing secret, merchant API keys used for MD5 signing, WeChat/Alipay app secrets.

## 4. Attacker profiles that matter

- **Unauthenticated internet attacker** against agent/merchant/ISV/member portals (all internet-facing, owner). Highest priority.
- **Authenticated low-privilege tenant**: a merchant, agent, ISV or member trying to read/modify another tenant's data or money. Owner: merchant accounts are created only by agents/operators (no open sign-up in practice) — but see open question Q1: `/api/auth/register` is publicly reachable in code. Members self-register via WeChat (`mbr/user/ctrl/AuthController` `/auth/member/register`, `/auth/code2Session`).
- **Merchant sub-users** (`subuser` roles) escalating within their merchant.
- **Not a primary attacker:** outsiders against `xxpay-manage` (owner: VPN/internal only). Operator-console findings need an internal/VPN attacker or an operator account.

## 5. Existing controls

- JWT (jjwt, HS512) in header or `?` parameter (`MchConstant.USER_TOKEN_KEY`), validated in each portal's `JwtAuthenticationTokenFilter`; token must also exist in Redis (`CACHEKEY_TOKEN_PREFIX_*`), and is revoked when the password reset time changes.
- Manage: URL-permission table via `MyInvocationSecurityMetadataSourceService` + `MyAccessDecisionManager` (URLs not in the table are allowed for any logged-in operator).
- Role checks with `@PreAuthorize("hasRole(...)")` (e.g. `AgentpayController` requires `MCH_ROLE_NORMAL`).
- Tenant scoping by session: controllers pass `getUser().getBelongInfoId()` to services (e.g. `PayOrderController`).
- Passwords: BCrypt (`SpringSecurityUtil.generateSSPassword`). Web login requires an image captcha; optional SMS/Google 2FA.
- Uploads: random UUID file names; images restricted by `XXPayUtil.getImgSuffix` allow-list (`MchConstant.ALLOW_UPLOAD_IMG_SUFFIX`).
- Pay-center notifies verified with MD5 signature (`verifyPayResponse`).
- Owner: secrets hardcoded in `application.yml` (`jwt.secret`, WeChat `appSecret`) are overridden in production config.

## 6. Security invariants

- **Authentication & cross-portal login (CWE-287, CWE-798):** every non-public endpoint is reached only through `JwtAuthenticationTokenFilter` with a Redis-backed token; a new path added to `web.ignoring()` must be safe for anonymous callers. Manage→portal "login as" (`/api/mgr_auth`) must rely on a secret that is not in source; **gap:** merchant `AuthController.mgrAuthToken` derives the token from `mchId + loginUserName + a constant in code + ddHHmm` (MD5), and the endpoint is public.
- **Authorization / tenant isolation (CWE-639, CWE-862, CWE-269):** every query and update of tenant data takes the tenant id from `getUser().getBelongInfoId()` (or the agent/ISV equivalent), never from a request parameter, and services filter by it (`findByMchIdAndXxx`). Unsafe pattern: `getById(id)` on a request-supplied id without an owner check. Sub-user actions must check role (`@PreAuthorize`). Manage URLs missing from the permission table are open to every operator.
- **Money movement integrity (CWE-345, CWE-362):** balance changes happen only in `xxpay-service` transactional methods with conditional updates (status/version guard); notify handlers (`PaymentController.payNotify`, manage `NotifyController.payNotify`) verify the signature before any state change and are idempotent on order status. Amounts come from the stored order, not the callback, except where verified by signature.
- **Injection (CWE-89):** MyBatis mappers in `xxpay-service/.../dao/mapper` use `#{}`; `${}` appears in generated `Example` criteria (`criterion.condition`), `order by ${orderByClause}` and `limit ${offset}, ${limit}` — safe only while those values are set in Java code (`setOrderByClause("createTime DESC")`) and never from request input.
- **SSRF (CWE-918):** outbound HTTP (`HttpClientUtil`, `FileUtils` URL download, `XXPayUtil`, `PrintUtils`, `PaydemoController`) only to configured hosts, never to request-supplied URLs (e.g. merchant notify URLs must be restricted from internal addresses).
- **XSS / CSRF (CWE-79, CWE-352):** CSRF disabled because auth is a header token; tokens accepted as a URL parameter weaken this (leak via logs/Referer). Layui front ends must escape server data; merchant-controlled content (goods, articles, store config) shown to members is stored-XSS surface.
- **File handling / path traversal (CWE-22, CWE-434):** uploads saved under configured dirs with UUID names and allow-listed suffixes (`getImgSuffix`); `FileUploadController.isv_cert` (manage) uses `FileUtils.getFileSuffix` without allow-list. Downloads (`/update/download/**`, bill files in `xxpay-task` static path `/mch_bill_down/**`, `PayDocController.downloadDemo`) must not take paths from input.
- **Deserialization (CWE-502):** fastjson 1.2.58 (known autoType gadget CVEs); `JSON.parse` on callback fields (e.g. `channelAttach`) must not enable autoType. Dubbo 2.7.1 has known deserialization CVEs — exposure depends on network placement of the Dubbo port.
- **Secrets & crypto (CWE-798, CWE-327):** JWT/WeChat secrets in `application.yml` are placeholders overridden in prod (owner). MD5-based signatures and the hardcoded `mgr_auth` constant are weak; secrets in Java source are not overridden by config.

## 7. Out of scope / accepted risk (owner)

- Nothing excluded from the scan. Hardcoded config secrets in `application.yml` are lower priority (overridden in prod).
- External attackers against `xxpay-manage` are out of scope (VPN only).

## 8. Open questions

- Q1: `/api/auth/register` (merchant) is public and creates a merchant in "audit pending" status given any valid `isvId` and an SMS code — is self-registration disabled in deployment, or do audited sign-ups become active merchants?
- Q2: Name and connect the infrastructure / `xxpay-pay` gateway repository.
- Q3: Is the Dubbo/Zookeeper network reachable only from the app hosts?
