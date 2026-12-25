"""Domain catalog: the 20 in-scope products.

Each product maps to:
- cpe_criteria: partial CPE 2.3 URIs used for NVD `cpeName` search
- aliases / banner patterns: deterministic product recognition hints
- apt_source_packages: distro source packages (Ubuntu/Debian) -> backport lookup
- advisory_urls: vendor advisory pages used as knowledge documents
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Product:
    key: str
    name: str
    cpe_criteria: tuple[str, ...]
    banner_patterns: tuple[str, ...]          # lowercase substrings seen in inputs
    ports: tuple[int, ...]
    apt_source_packages: tuple[str, ...] = ()
    advisory_urls: tuple[str, ...] = ()
    nvd_keywords: tuple[str, ...] = ()        # fallback keyword search terms
    ghsa_ecosystems: tuple[tuple[str, str], ...] = ()  # (ecosystem, package)


PRODUCTS: list[Product] = [
    Product(
        key="openssh", name="OpenSSH",
        cpe_criteria=("cpe:2.3:a:openbsd:openssh",),
        banner_patterns=("ssh-2.0-openssh", "openssh_", "sshd", "openssh"),
        ports=(22,),
        apt_source_packages=("openssh",),
        advisory_urls=("https://www.openssh.com/releasenotes.html",),
        nvd_keywords=("OpenSSH",),
    ),
    Product(
        key="httpd", name="Apache HTTP Server",
        cpe_criteria=("cpe:2.3:a:apache:http_server",),
        banner_patterns=("server: apache/", "apache/2.", "httpd"),
        ports=(80, 443, 8080),
        apt_source_packages=("apache2",),
        advisory_urls=("https://httpd.apache.org/security/vulnerabilities_24.html",
                       "https://httpd.apache.org/security/vulnerabilities_22.html"),
        nvd_keywords=("httpd",),
    ),
    Product(
        key="nginx", name="nginx",
        cpe_criteria=("cpe:2.3:a:f5:nginx", "cpe:2.3:a:nginx:nginx"),
        banner_patterns=("server: nginx/", "nginx/1.", "nginx"),
        ports=(80, 443, 8080),
        apt_source_packages=("nginx",),
        advisory_urls=("https://nginx.org/en/security_advisories.html",),
        nvd_keywords=("nginx",),
    ),
    Product(
        key="tomcat", name="Apache Tomcat",
        cpe_criteria=("cpe:2.3:a:apache:tomcat",),
        banner_patterns=("apache-coyote", "apache tomcat", "/manager/html", "catalina"),
        ports=(8080, 8443),
        apt_source_packages=("tomcat9", "tomcat10"),
        advisory_urls=("https://tomcat.apache.org/security-9.html",
                       "https://tomcat.apache.org/security-10.html"),
        nvd_keywords=("Tomcat",),
        ghsa_ecosystems=(("Maven", "org.apache.tomcat:tomcat-embed-core"),),
    ),
    Product(
        key="confluence", name="Atlassian Confluence",
        cpe_criteria=("cpe:2.3:a:atlassian:confluence",
                      "cpe:2.3:a:atlassian:confluence_data_center"),
        banner_patterns=("atlassian confluence", "confluence 7", "powered by atlassian"),
        ports=(8090,),
        advisory_urls=("https://confluence.atlassian.com/display/DOC/Confluence+Security+Advisories",),
        nvd_keywords=("Confluence",),
    ),
    Product(
        key="jira", name="Atlassian Jira",
        cpe_criteria=("cpe:2.3:a:atlassian:jira", "cpe:2.3:a:atlassian:jira_core",
                      "cpe:2.3:a:atlassian:jira_service_management"),
        banner_patterns=("atlassian jira", "jira software", "jira service management"),
        ports=(8080,),
        advisory_urls=("https://jira.atlassian.com/secure/ReleaseNotes!view.jspa?aProject=10600",),
        nvd_keywords=("Jira",),
    ),
    Product(
        key="jenkins", name="Jenkins",
        cpe_criteria=("cpe:2.3:a:jenkins:jenkins",),
        banner_patterns=("x-jenkins", "jenkins", "hudson"),
        ports=(8080, 50000),
        advisory_urls=("https://www.jenkins.io/security/advisories/",),
        nvd_keywords=("Jenkins",),
        ghsa_ecosystems=(("Maven", "org.jenkins-ci.main:jenkins-core"),),
    ),
    Product(
        key="gitlab", name="GitLab",
        cpe_criteria=("cpe:2.3:a:gitlab:gitlab", "cpe:2.3:a:gitlab:gitlab_ce",
                      "cpe:2.3:a:gitlab:gitlab_ee"),
        banner_patterns=("gitlab", "/users/sign_in"),
        ports=(80, 443, 8080),
        advisory_urls=("https://about.gitlab.com/releases/patches/",),
        nvd_keywords=("GitLab",),
    ),
    Product(
        key="teamcity", name="JetBrains TeamCity",
        cpe_criteria=("cpe:2.3:a:jetbrains:teamcity",),
        banner_patterns=("teamcity",),
        ports=(8111,),
        advisory_urls=("https://www.jetbrains.com/privacy-security/issues-fixed",),
        nvd_keywords=("TeamCity",),
    ),
    Product(
        key="grafana", name="Grafana",
        cpe_criteria=("cpe:2.3:a:grafana:grafana",),
        banner_patterns=("grafana", "/api/health"),
        ports=(3000,),
        apt_source_packages=("grafana",),
        advisory_urls=("https://grafana.com/security/security-advisories/",),
        nvd_keywords=("Grafana",),
        ghsa_ecosystems=(("Go", "github.com/grafana/grafana"),),
    ),
    Product(
        key="activemq", name="Apache ActiveMQ",
        cpe_criteria=("cpe:2.3:a:apache:activemq",),
        banner_patterns=("activemq", "/admin", "openwire"),
        ports=(8161, 61616),
        advisory_urls=("https://activemq.apache.org/security-notices",),
        nvd_keywords=("ActiveMQ",),
        ghsa_ecosystems=(("Maven", "org.apache.activemq:activemq-broker"),),
    ),
    Product(
        key="fortios", name="Fortinet FortiOS",
        cpe_criteria=("cpe:2.3:o:fortinet:fortios",),
        banner_patterns=("/remote/login", "fortios", "fortigate", "ssl-vpn"),
        ports=(443, 10443, 4433),
        advisory_urls=("https://www.fortiguard.com/psirt",),
        nvd_keywords=("FortiOS", "FortiGate"),
    ),
    Product(
        key="netscaler", name="NetScaler ADC / Gateway",
        cpe_criteria=("cpe:2.3:a:citrix:netscaler_gateway",
                      "cpe:2.3:a:citrix:netscaler_application_delivery_controller"),
        banner_patterns=("/logon/logonpoint", "netscaler", "citrix gateway", "citrix adc"),
        ports=(443, 80),
        advisory_urls=("https://support.citrix.com/article/CTX594373",),
        nvd_keywords=("NetScaler", "Citrix ADC"),
    ),
    Product(
        key="ivanti-ics", name="Ivanti Connect Secure",
        cpe_criteria=("cpe:2.3:a:ivanti:connect_secure",
                      "cpe:2.3:a:pulsesecure:pulse_connect_secure"),
        banner_patterns=("/dana-na/", "pulse connect secure", "ivanti connect secure"),
        ports=(443, 80),
        advisory_urls=("https://help.ivanti.com/mig/help/en-US/ICS/",),
        nvd_keywords=("Connect Secure", "Pulse Connect Secure"),
    ),
    Product(
        key="panos", name="Palo Alto PAN-OS",
        cpe_criteria=("cpe:2.3:o:paloaltonetworks:pan-os",),
        banner_patterns=("/global-protect/login.esp", "pan-os", "globalprotect", "global-protect"),
        ports=(443, 8443),
        advisory_urls=("https://security.paloaltonetworks.com/",),
        nvd_keywords=("PAN-OS", "GlobalProtect"),
    ),
    Product(
        key="bigip", name="F5 BIG-IP",
        cpe_criteria=("cpe:2.3:a:f5:big-ip_local_traffic_manager",
                      "cpe:2.3:a:f5:big-ip_access_policy_management",
                      "cpe:2.3:a:f5:big-ip_application_security_manager"),
        banner_patterns=("/tmui/login.jsp", "big-ip", "tmui", "f5 networks"),
        ports=(443, 8443),
        advisory_urls=("https://my.f5.com/manage/s/article/K000130486",),
        nvd_keywords=("BIG-IP",),
    ),
    Product(
        key="wordpress", name="WordPress",
        cpe_criteria=("cpe:2.3:a:wordpress:wordpress",),
        banner_patterns=("/wp-login.php", "wp-content", "wordpress"),
        ports=(80, 443),
        apt_source_packages=("wordpress",),
        advisory_urls=("https://wordpress.org/documentation/faq-release-notes/",),
        nvd_keywords=("WordPress",),
    ),
    Product(
        key="drupal", name="Drupal",
        cpe_criteria=("cpe:2.3:a:drupal:drupal",),
        banner_patterns=("x-generator: drupal", "drupal"),
        ports=(80, 443),
        advisory_urls=("https://www.drupal.org/security",),
        nvd_keywords=("Drupal",),
    ),
    Product(
        key="joomla", name="Joomla",
        cpe_criteria=("cpe:2.3:a:joomla:joomla",),
        banner_patterns=("/administrator/", "joomla"),
        ports=(80, 443),
        advisory_urls=("https://developer.joomla.org/security-centre.html",),
        nvd_keywords=("Joomla",),
    ),
    Product(
        key="exchange", name="Microsoft Exchange Server",
        cpe_criteria=("cpe:2.3:a:microsoft:exchange_server",),
        banner_patterns=("/owa/", "x-owa-version", "exchange server", "exch"),
        ports=(443, 25),
        advisory_urls=("https://msrc.microsoft.com/update-guide/vulnerability/",),
        nvd_keywords=("Exchange Server",),
    ),
]

BY_KEY: dict[str, Product] = {p.key: p for p in PRODUCTS}

# Map distro apt source packages back to product keys for backport lookups.
APT_TO_PRODUCT: dict[str, str] = {}
for _p in PRODUCTS:
    for _pkg in _p.apt_source_packages:
        APT_TO_PRODUCT[_pkg] = _p.key
