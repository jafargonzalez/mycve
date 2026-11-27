"""Deterministic precondition derivation + observation mapping.

Advisory descriptions contain the trigger words for a CVE's preconditions
(mod_cgi, resolver, SSL-VPN, /cli, 2FA, OpenWire...). Turning them into
properly-worded preconditions means:

- the baseline (no LLM) still asks the right questions;
- findings carry the advisory's key terms (observations are matched to
  preconditions by substring, so wording decides scoring);
- `required` encodes semantics: refuting a required precondition rules the CVE
  out. reason_key: a patch plugin -> vendor_patch_applied; otherwise
  precondition_refuted. Hardening/network facts (2FA enforced, segmentation)
  lower EXPOSURE (risk) but do not remove the vulnerable code -> required=False.
- `cap` marks a GATE whose absence on a stock deployment caps applicability
  while unproven (Require all denied, mod_cgi, resolver, mp4, anonymous read).
  A mitigation plugin (usually absent) has no cap: the CVE stays high until
  the plugin is confirmed installed.
- `default_on` gates are ON in a stock deployment (Jenkins CLI, OpenWire,
  SSL-VPN on an SSL-VPN box, NetScaler Gateway, self-hosted editions) and
  start satisfied.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .evidence import Precondition


@dataclass(frozen=True)
class Rule:
    products: tuple[str, ...] | None
    trigger: re.Pattern                    # matches candidate title+description
    token: str
    text: str
    key: str
    required: bool
    cap: float | None = None               # applicability cap while unknown
    default_on: bool = False               # ON in a stock deployment
    profile_ok: re.Pattern | None = None   # profile text -> satisfied at seed
    plugin: bool = False                   # vendor patch plugin semantics
    always: bool = False                   # product-level: derive regardless
                                           # of description wording


def _rx(p: str) -> re.Pattern:
    return re.compile(p, re.I)


RULES: list[Rule] = [
    Rule(("httpd",), _rx(r"path traversal|normalization|%2e%2e|\.\./\.\./"),
         "require_all_denied",
         "directories outside the document root are NOT protected by "
         "'Require all denied' - the protection is absent or overridden "
         "(Require all denied)",
         "config", True, cap=0.45),
    Rule(("httpd",), _rx(r"mod_cgi|cgid|cgi\.py|path traversal|normalization"
                         r"|%2e%2e|\.\./\.\./"),
         "mod_cgi", "mod_cgi (cgid_module) is loaded and an alias such as "
                    "*.py maps to it (mod_cgi)",
         "module", True, cap=0.45),
    Rule(("openssh",), _rx(r"glibc|signal handler|signet|race condition"),
         "glibc", "target is a glibc-based Linux system (glibc)",
         "platform", False,
         profile_ok=_rx(r"ubuntu|linux|glibc|debian")),
    Rule(("nginx",), _rx(r"\bresolver\b"),
         "resolver", "the 'resolver' directive is configured "
                     "(resolver directive)",
         "config", True, cap=0.40),
    Rule(("nginx",), _rx(r"\bmp4\b"),
         "mp4", "the mp4 module is present, i.e. an nginx-extras build "
                "(mp4 module (nginx-extras))",
         "config", True, cap=0.40),
    Rule(("jenkins",), _rx(r"/cli\b|cli command|command line|args.file|@arg"),
         "cli", "the /cli endpoint is enabled (CLI)", "config", True,
         default_on=True),
    Rule(("jenkins",), _rx(r"overall ?/? ?read|anonymous read"),
         "anonymous", "anonymous Overall/Read access is granted "
                      "(anonymous Overall/Read access)",
         "access", True, cap=0.45,
         always=True),   # deployment gate: anonymous read arms ANY unauth
                         # Jenkins endpoint, even advisories whose text
                         # never names it (CVE-2024-23897 @argfile)
    Rule(("gitlab",), _rx(r"password reset|two[- ]?factor|2fa"),
         "two_factor", "two-factor authentication (2FA) is not enforced for "
                       "all users (two-factor authentication (2FA))",
         "access", False),
    Rule(("fortios",), _rx(r"ssl[- ]?vpn|out[- ]?of[- ]?bounds|stack overflow"),
         "ssl_vpn", "SSL-VPN web mode (the /remote login portal) is enabled "
                    "(SSL-VPN)",
         "config", False, default_on=True,
         profile_ok=_rx(r"ssl[- ]?vpn|/remote|webmode|web mode")),
    Rule(("netscaler",), _rx(r"citrix|netscaler|gateway|nsi\b|nss\.js|vserver"),
         "gateway", "the Gateway / AAA feature (VPN virtual server) is "
                    "enabled (Gateway (AAA/VPN))",
         "config", False, default_on=True,
         profile_ok=_rx(r"gateway|aaa|vpn|logonpoint"), always=True),
    Rule(("activemq",), _rx(r"openwire|61616|transport connector|broker|deserializ"),
         "openwire", "the OpenWire broker port 61616 is reachable by "
                     "attackers (OpenWire port 61616)",
         "network", False, default_on=True,
         profile_ok=_rx(r"61616|openwire")),
    Rule(("teamcity",), _rx(r"deserial|web installer|installer|patch|access "
                            r"control|path traversal"),
         "patch_plugin", "no vendor security patch plugin is installed "
                         "against this CVE (security patch plugin)",
         "patch", True, plugin=True,
         always=True),   # product-level mechanism: JetBrains ships ONE patch
                         # plugin covering its published CVEs - gating on the
                         # per-CVE title wording missed auth-bypass advisories,
    Rule(("confluence", "jira"),
         _rx(r"oql|template|server|data center|expression injection"),
         "self_hosted", "product is self-hosted Server/Data Center, not Cloud"
                        " (self-hosted Server/Data Center)",
         "edition", True, default_on=True,
         profile_ok=_rx(r"server|data center|self.?hosted|خودمیزبان|سرور")),
    Rule(None, _rx(r"authenticated user|low privilege|requires authentication"
                   r"|privileged account"),
         "authenticated", "the attacker already has an authenticated "
                          "low-privilege account (authenticated access)",
         "access", False),
]


def derive(cand, asset, profile_text: str = "") -> list[Precondition]:
    """Derived preconditions for one candidate, deduped by token."""
    hay = f"{cand.title} {cand.description}"
    out: list[Precondition] = []
    seen: set[str] = set()
    for i, r in enumerate(RULES):
        if r.products and asset.product_key not in r.products:
            continue
        if not r.always and not r.trigger.search(hay):
            continue
        if r.token in seen:
            continue
        seen.add(r.token)
        status, ev = "unknown", []
        if r.profile_ok and profile_text and r.profile_ok.search(profile_text):
            status, ev = "satisfied", ["profile:input_text"]
        elif r.default_on and not r.plugin:
            status, ev = "satisfied", ["profile:default"]
        out.append(Precondition(
            id=f"d{i}", text=r.text, status=status, required=r.required,
            key=r.key, cap=r.cap, token=r.token, plugin=r.plugin,
            claims={e: status for e in ev}, evidence=ev))
    return out


# ------------------------------------------------ observation -> precondition
# (observation regex, precondition token, claim on the precondition AS WORDED,
#  decisive?)  Applied blindly to every active finding whose preconditions
# contain the token - safe because each scenario is single-product.
OBS_MAP: list[tuple[re.Pattern, str, str, bool]] = [
    (_rx(r"require all denied"), "require_all_denied", "refuted", False),
    (_rx(r"cgid?_module|mod_cgi"), "mod_cgi", "satisfied", False),
    (_rx(r"allow anonymous|anonymous read|overall ?/?read|ناشناس.{0,20}فعال"
         r"|فعال.{0,20}ناشناس"), "anonymous", "satisfied", False),
    (_rx(r"cli.{0,50}(غیرفعال|disable|بسته|پاسخ نمی)|غیرفعال.{0,50}cli"
         r"|اسکریپت مدیریتی"), "cli", "refuted", False),
    (_rx(r"(?<!غیر)فعال.{0,30}cli|cli.{0,30}(?<!غیر)فعال|allow cli"),
     "cli", "satisfied", False),
    (_rx(r"two[- ]?factor|2fa|دومرحله"), "two_factor", "refuted", False),
    (_rx(r"vpn virtual server|vserver|logonpoint"), "gateway", "satisfied",
     False),
    (_rx(r"61616|openwire"), "openwire", "satisfied", False),
    (_rx(r"ssl[- ]?vpn|/remote|web ?mode"), "ssl_vpn", "satisfied", False),
    # 'admin says web mode disabled' is an UNVERIFIED workaround claim:
    # NOTE it, do not refute (the version evidence still says vulnerable).
    (_rx(r"(config|پیکربندی|تنظیمات).{0,40}(resolver|mp4|nginx-extras)"
         r"|(resolver|mp4|nginx-extras).{0,40}(وجود ندارد|نیست|install|نصب)"),
     "resolver", "refuted", False),
    (_rx(r"(config|پیکربندی|تنظیمات).{0,60}mp4|mp4.{0,40}(وجود ندارد|نیست)"
         r"|nginx-extras.{0,30}نصب نیست"), "mp4", "refuted", False),
    (_rx(r"patch plugin|افزونه.{0,50}پچ|پچ.{0,50}افزونه"), "patch_plugin",
     "refuted", False),
    (_rx(r"glibc|libc6"), "glibc", "satisfied", False),
    (_rx(r"system information|self.?hosted|data center|خودمیزبان"),
     "self_hosted", "satisfied", False),
]

PATCH_OBS = _rx(r"patch plugin|افزونه.{0,50}پچ|پچ.{0,50}افزونه")

# observations that are notes, not CVE state changes
NOTE_RX: list[tuple[re.Pattern, str]] = [
    (_rx(r"audit ?log|حساب ادمین ناشناس|admin account.{0,60}created"
         r"|قبل از نصب افزونه"),
     "Possible past compromise: an anonymous admin account appears in the "
     "audit log created BEFORE the security patch plugin was installed - "
     "investigate that account and the incident history."),
    (_rx(r"(web ?mode|ssl[- ]?vpn).{0,60}(غیرفعال|disable)"
         r"|غیرفعال.{0,60}(web ?mode|ssl)"),
     "Operator CLAIMS SSL-VPN web mode was disabled but this is unverified; "
     "the version evidence still shows the vulnerable build. Verify "
     "/remote/login is really closed before treating this as mitigated."),
]
