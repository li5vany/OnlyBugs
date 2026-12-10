// Curated technology taxonomy. Each technology belongs to one family and has
// aliases that are matched as whole words / word n-grams (see classify.ts).
// Adding a technology = adding one line below.

export interface Family {
  id: string;
  label: string;
}

export interface Tech {
  id: string;
  label: string;
  family: string;
  /** Lowercase aliases (single words or multi-word phrases). The label is added automatically. */
  aliases: string[];
  vendor?: string;
  /** CPE vendor names that map to this tech regardless of product (e.g. "fortinet"). */
  cpeVendors?: string[];
}

export const FAMILIES: Family[] = [
  { id: "os", label: "Operating systems" },
  { id: "cloud", label: "Cloud & hosting" },
  { id: "saas", label: "SaaS & collaboration" },
  { id: "network", label: "Network & edge" },
  { id: "browser", label: "Browsers" },
  { id: "database", label: "Databases" },
  { id: "webserver", label: "Web servers & proxies" },
  { id: "container", label: "Containers & orchestration" },
  { id: "devtools", label: "CI/CD & dev tools" },
  { id: "observability", label: "Observability" },
  { id: "cms", label: "CMS & e-commerce" },
  { id: "ecosystem", label: "Package ecosystems" },
  { id: "language", label: "Languages & runtimes" },
  { id: "library", label: "Frameworks & libraries" },
  { id: "ai", label: "AI / ML" },
  { id: "identity", label: "Identity & SSO" },
  { id: "virtualization", label: "Virtualization" },
  { id: "mobile", label: "Mobile & messaging" },
  { id: "iot_ics", label: "IoT / ICS / OT" },
  { id: "hardware", label: "Hardware & firmware" },
  { id: "enterprise", label: "Enterprise apps" },
  { id: "storage", label: "Storage, backup & file transfer" },
  { id: "security", label: "Security products" },
  { id: "email", label: "Email & communication" },
];

type TechTuple = [id: string, label: string, family: string, aliases: string[], vendor?: string, cpeVendors?: string[]];

const T: TechTuple[] = [
  // --- OS
  ["windows", "Windows", "os", ["microsoft windows", "windows server", "windows 10", "windows 11", "win32k", "ntlm", "smbv3", "windows kernel", "hyper-v"], "Microsoft"],
  ["linux", "Linux", "os", ["linux kernel", "ubuntu", "debian", "red hat", "rhel", "fedora", "centos", "suse", "opensuse", "almalinux", "rocky linux", "arch linux", "gentoo", "alpine linux", "glibc", "systemd", "sudo", "usn", "glsa"], undefined, ["linux", "canonical", "debian", "redhat", "suse", "fedoraproject"]],
  ["macos", "macOS", "os", ["mac os", "os x", "mac os x", "macbook"], "Apple"],
  ["ios", "iOS", "os", ["ipados", "iphone", "ipad", "watchos", "visionos", "tvos"], "Apple"],
  ["android", "Android", "os", ["android os", "google pixel", "aosp"], "Google"],
  ["chromeos", "ChromeOS", "os", ["chrome os", "chromebook"], "Google"],
  ["freebsd", "FreeBSD", "os", ["openbsd", "netbsd"]],
  ["unix", "Unix", "os", ["solaris", "aix", "hp-ux"]],
  // --- Cloud
  ["aws", "AWS", "cloud", ["amazon web services", "amazon s3", "aws lambda", "ec2", "amazon ec2", "cloudfront", "route 53", "iam identity center", "aws parallelcluster"], "Amazon", []],
  ["azure", "Azure", "cloud", ["microsoft azure", "azure devops", "azure ad", "azure functions", "aks"], "Microsoft"],
  ["gcp", "Google Cloud", "cloud", ["gcp", "google cloud platform", "gke", "google kubernetes engine", "cloud run", "bigquery", "vertex ai"], "Google"],
  ["cloudflare", "Cloudflare", "cloud", ["cloudflare workers"], "Cloudflare", ["cloudflare"]],
  ["oracle_cloud", "Oracle Cloud", "cloud", ["oracle cloud infrastructure"], "Oracle"],
  ["digitalocean", "DigitalOcean", "cloud", ["digital ocean"], "DigitalOcean"],
  ["akamai", "Akamai / Linode", "cloud", ["linode", "akamai"], "Akamai"],
  ["vercel", "Vercel", "cloud", [], "Vercel"],
  ["netlify", "Netlify", "cloud", [], "Netlify"],
  ["heroku", "Heroku", "cloud", [], "Salesforce"],
  ["supabase", "Supabase", "cloud", [], "Supabase"],
  // --- SaaS
  ["m365", "Microsoft 365", "saas", ["office 365", "microsoft 365", "m365", "o365", "onedrive"], "Microsoft"],
  ["google_workspace", "Google Workspace", "saas", ["gmail", "google workspace", "google drive", "google docs"], "Google"],
  ["salesforce", "Salesforce", "saas", ["salesforce", "salesloft"], "Salesforce"],
  ["slack", "Slack", "saas", [], "Salesforce"],
  ["zoom", "Zoom", "saas", ["zoom workplace"], "Zoom", ["zoom"]],
  ["discord", "Discord", "saas", [], "Discord"],
  ["twilio", "Twilio", "saas", ["sendgrid"], "Twilio"],
  ["dropbox", "Dropbox", "saas", [], "Dropbox"],
  ["reddit", "Reddit", "saas", [], "Reddit"],
  ["shopify", "Shopify", "saas", [], "Shopify"],
  ["stripe", "Stripe", "saas", [], "Stripe"],
  ["servicenow", "ServiceNow", "saas", [], "ServiceNow", ["servicenow"]],
  ["snowflake", "Snowflake", "saas", [], "Snowflake"],
  // --- Network / edge
  ["cisco", "Cisco", "network", ["cisco ios", "ios xe", "ios xr", "nx-os", "cisco asa", "firepower", "webex", "meraki", "cisco ise"], "Cisco", ["cisco"]],
  ["fortinet", "Fortinet", "network", ["fortios", "fortigate", "fortiweb", "fortimanager", "fortianalyzer", "fortiproxy", "forticlient", "fortisiem", "fortiswitch", "fortivoice", "forticlientems"], "Fortinet", ["fortinet"]],
  ["paloalto", "Palo Alto Networks", "network", ["palo alto", "pan-os", "globalprotect", "prisma access", "cortex xdr", "expedition"], "Palo Alto Networks", ["paloaltonetworks"]],
  ["ivanti", "Ivanti", "network", ["ivanti connect secure", "pulse secure", "ivanti epmm", "mobileiron", "policy secure", "ivanti csa", "neurons"], "Ivanti", ["ivanti", "pulsesecure"]],
  ["citrix", "Citrix", "network", ["netscaler", "citrix adc", "citrix gateway", "xenapp", "xendesktop", "sharefile", "citrix bleed"], "Citrix", ["citrix"]],
  ["juniper", "Juniper", "network", ["junos", "junos os", "srx", "session smart router"], "Juniper Networks", ["juniper"]],
  ["sonicwall", "SonicWall", "network", ["sonicos", "sma 100", "sma1000"], "SonicWall", ["sonicwall"]],
  ["f5", "F5", "network", ["big-ip", "big ip", "nginx plus", "f5 networks"], "F5", ["f5"]],
  ["checkpoint", "Check Point", "network", ["check point", "quantum gateway"], "Check Point", ["checkpoint"]],
  ["zyxel", "Zyxel", "network", [], "Zyxel", ["zyxel"]],
  ["mikrotik", "MikroTik", "network", ["routeros"], "MikroTik", ["mikrotik"]],
  ["ubiquiti", "Ubiquiti", "network", ["unifi"], "Ubiquiti", ["ui", "ubiquiti"]],
  ["netgear", "Netgear", "network", [], "Netgear", ["netgear"]],
  ["tplink", "TP-Link", "network", ["tp-link", "tplink"], "TP-Link", ["tp-link", "tp-link_systems"]],
  ["dlink", "D-Link", "network", ["d-link", "dlink"], "D-Link", ["dlink", "d-link"]],
  ["aruba", "HPE Aruba", "network", ["aruba", "arubaos", "aruba networks"], "HPE", ["arubanetworks"]],
  ["watchguard", "WatchGuard", "network", ["fireware"], "WatchGuard", ["watchguard"]],
  ["openssh", "OpenSSH", "network", ["ssh", "sshd", "regresshion"], "OpenBSD", ["openbsd"]],
  ["openvpn", "VPN (OpenVPN / WireGuard / IPsec)", "network", ["wireguard", "openvpn", "vpn client", "ssl vpn", "ipsec"]],
  ["huawei", "Huawei", "network", [], "Huawei", ["huawei"]],
  ["arista", "Arista", "network", [], "Arista", ["arista"]],
  // --- Browsers
  ["chrome", "Chrome / Chromium", "browser", ["chrome", "google chrome", "chromium", "v8", "skia", "chrome stable"], "Google"],
  ["firefox", "Firefox", "browser", ["mozilla firefox", "thunderbird", "firefox esr", "spidermonkey"], "Mozilla", ["mozilla"]],
  ["safari", "Safari / WebKit", "browser", ["webkit", "javascriptcore"], "Apple"],
  ["edge", "Microsoft Edge", "browser", ["microsoft edge", "edge chromium"], "Microsoft"],
  // --- Databases
  ["mysql", "MySQL", "database", ["mariadb"]],
  ["postgresql", "PostgreSQL", "database", ["postgres", "postgresql"], undefined, ["postgresql"]],
  ["mongodb", "MongoDB", "database", ["mongo"], "MongoDB", ["mongodb"]],
  ["redis", "Redis", "database", ["valkey"], "Redis", ["redis"]],
  ["oracle_db", "Oracle Database", "database", ["oracle database", "oracle db"], "Oracle"],
  ["sqlserver", "SQL Server", "database", ["sql server", "mssql", "microsoft sql server"], "Microsoft"],
  ["sqlite", "SQLite", "database", [], undefined, ["sqlite"]],
  ["elasticsearch", "Elasticsearch", "database", ["kibana", "logstash", "opensearch", "elastic stack"], "Elastic", ["elasticsearch"]],
  ["clickhouse", "ClickHouse", "database", [], "ClickHouse"],
  ["cassandra", "Cassandra", "database", ["apache cassandra"]],
  // --- Web servers / proxies
  ["apache_httpd", "Apache HTTP Server", "webserver", ["apache http server", "apache httpd", "httpd", "mod_ssl"], "Apache"],
  ["nginx", "nginx", "webserver", ["nginx", "angie", "ingress-nginx", "ingress nginx"], "F5"],
  ["iis", "IIS", "webserver", ["internet information services", "microsoft iis"], "Microsoft"],
  ["tomcat", "Apache Tomcat", "webserver", ["tomcat", "apache tomcat"], "Apache"],
  ["envoy", "Envoy", "webserver", ["envoy proxy"]],
  ["haproxy", "HAProxy", "webserver", []],
  ["caddy", "Caddy", "webserver", ["traefik"]],
  // --- Containers
  ["kubernetes", "Kubernetes", "container", ["k8s", "kubelet", "kubectl", "kube-apiserver", "helm", "istio", "argo cd", "argocd", "rancher", "eks", "openshift"], undefined, ["kubernetes"]],
  ["docker", "Docker", "container", ["docker desktop", "docker engine", "moby", "buildkit", "docker hub"], "Docker", ["docker"]],
  ["containerd", "containerd / runc", "container", ["containerd", "runc", "podman", "cri-o"]],
  // --- Dev tools / CI-CD
  ["github", "GitHub", "devtools", ["github actions", "github enterprise", "github enterprise server", "copilot", "gh cli"], "GitHub"],
  ["gitlab", "GitLab", "devtools", ["gitlab ce", "gitlab ee", "gitlab runner"], "GitLab", ["gitlab"]],
  ["jenkins", "Jenkins", "devtools", ["jenkins plugin"], "Jenkins", ["jenkins"]],
  ["atlassian", "Atlassian", "devtools", ["jira", "confluence", "bitbucket", "bamboo", "jira service management", "trello"], "Atlassian", ["atlassian"]],
  ["teamcity", "JetBrains", "devtools", ["teamcity", "jetbrains", "intellij", "youtrack"], "JetBrains", ["jetbrains"]],
  ["vscode", "VS Code / Visual Studio", "devtools", ["visual studio code", "vs code", "vscode", "visual studio"], "Microsoft"],
  ["git", "Git", "devtools", ["git-scm", "libgit2"], undefined, ["git-scm"]],
  ["hashicorp", "HashiCorp", "devtools", ["terraform", "hashicorp vault", "hashicorp consul", "vagrant"], "HashiCorp", ["hashicorp"]],
  ["ansible", "Ansible", "devtools", ["puppet", "chef", "saltstack", "salt minion"]],
  ["artifactory", "JFrog / Nexus", "devtools", ["artifactory", "jfrog", "sonatype nexus", "nexus repository"]],
  ["sonarqube", "SonarQube", "devtools", ["sonarqube"]],
  ["cicd", "CI/CD pipelines", "devtools", ["ci/cd", "build pipeline", "circleci", "travis ci", "tj-actions"]],
  // --- Observability
  ["grafana", "Grafana", "observability", ["grafana"], "Grafana Labs", ["grafana"]],
  ["prometheus", "Prometheus", "observability", []],
  ["splunk", "Splunk", "observability", ["splunk enterprise"], "Cisco", ["splunk"]],
  ["datadog", "Datadog", "observability", [], "Datadog"],
  // --- CMS / e-commerce
  ["wordpress", "WordPress", "cms", ["wordpress plugin", "wp plugin", "woocommerce", "elementor", "wordfence", "wpscan"], "WordPress", ["wordpress"]],
  ["drupal", "Drupal", "cms", [], "Drupal", ["drupal"]],
  ["joomla", "Joomla", "cms", ["joomla!"], "Joomla", ["joomla"]],
  ["magento", "Adobe Commerce / Magento", "cms", ["magento", "adobe commerce", "sessionreaper"], "Adobe"],
  ["typo3", "TYPO3", "cms", []],
  ["craftcms", "Craft CMS", "cms", ["craft cms"]],
  ["sitecore", "Sitecore", "cms", [], "Sitecore", ["sitecore"]],
  ["liferay", "Liferay", "cms", [], "Liferay", ["liferay"]],
  // --- Package ecosystems
  ["npm", "npm", "ecosystem", ["npm package", "npm packages", "npmjs", "node package"]],
  ["pypi", "PyPI", "ecosystem", ["pypi", "pip", "python package"]],
  ["maven", "Maven", "ecosystem", ["maven central", "gradle"]],
  ["nuget", "NuGet", "ecosystem", []],
  ["golang_pkg", "Go modules", "ecosystem", ["go module", "go modules", "golang.org", "pkg.go.dev"]],
  ["crates", "crates.io", "ecosystem", ["crates.io", "rustsec"]],
  ["rubygems", "RubyGems", "ecosystem", ["rubygem", "rubygems"]],
  ["composer", "Composer / Packagist", "ecosystem", ["packagist", "composer package"]],
  ["actions", "GitHub Actions", "ecosystem", ["github action", "github actions workflow"]],
  ["hex", "Hex (Erlang/Elixir)", "ecosystem", ["erlang", "elixir", "hex.pm"]],
  ["pub", "Pub (Dart/Flutter)", "ecosystem", ["dart", "flutter"]],
  ["swift_pkg", "Swift / CocoaPods", "ecosystem", ["cocoapods", "swift package"]],
  ["vscode_ext", "IDE extensions", "ecosystem", ["vs code extension", "open vsx", "openvsx", "browser extension", "chrome extension"]],
  // --- Languages / runtimes
  ["java", "Java", "language", ["jdk", "jre", "openjdk", "java se"]],
  ["python", "Python", "language", ["cpython"]],
  ["nodejs", "Node.js", "language", ["node.js", "nodejs", "deno"], undefined, ["nodejs"]],
  ["php", "PHP", "language", [], undefined, ["php"]],
  ["ruby", "Ruby", "language", []],
  ["rust", "Rust", "language", ["rustlang"]],
  ["golang", "Go", "language", ["golang"], undefined, ["golang"]],
  ["dotnet", ".NET", "language", [".net", "asp.net", "asp.net core", ".net core", "dotnet", ".net framework"], "Microsoft"],
  ["perl", "Perl", "language", []],
  // --- Frameworks / libraries
  ["spring", "Spring", "library", ["spring framework", "spring boot", "spring cloud", "spring security"], "VMware", ["vmware"]],
  ["django", "Django", "library", [], undefined, ["djangoproject"]],
  ["flask", "Flask", "library", ["werkzeug"]],
  ["rails", "Ruby on Rails", "library", ["rails", "ruby on rails"]],
  ["laravel", "Laravel", "library", ["livewire", "symfony"]],
  ["react", "React / Next.js", "library", ["react.js", "reactjs", "react native", "react-dom", "next.js", "nextjs", "react server components", "react2shell"]],
  ["angular", "Angular / Vue", "library", ["angular", "vue", "vue.js", "nuxt", "svelte", "vite"]],
  ["express", "Express", "library", ["express.js", "expressjs"]],
  ["struts", "Apache Struts", "library", ["struts", "apache struts"]],
  ["log4j", "Log4j", "library", ["log4j", "log4shell", "logback"]],
  ["openssl", "OpenSSL", "library", ["openssl", "libressl", "boringssl", "gnutls"], undefined, ["openssl"]],
  ["curl", "curl / libcurl", "library", ["libcurl"]],
  ["libxml", "libxml2 / XML libs", "library", ["libxml2", "libxslt", "expat"]],
  ["imagemagick", "Image & media libs", "library", ["imagemagick", "ffmpeg", "libwebp", "libpng", "libtiff", "ghostscript", "gstreamer", "libvpx"]],
  ["zlib", "Compression libs", "library", ["zlib", "xz", "xz utils", "7-zip", "winrar", "libarchive"]],
  ["apache_misc", "Apache Software Foundation", "library", ["apache software foundation", "apache commons", "apache kafka", "apache airflow", "apache activemq", "activemq", "apache solr", "apache ofbiz", "apache superset", "apache camel", "apache tika", "apache cxf", "apache hadoop", "apache spark", "apache nifi", "apache zookeeper"], "Apache", ["apache"]],
  ["jackson", "Serialization libs", "library", ["jackson-databind", "fastjson", "snakeyaml", "xstream", "protobuf"]],
  // --- AI / ML
  ["llm", "LLMs & AI apps", "ai", ["llm", "large language model", "chatgpt", "openai", "anthropic", "claude", "gemini", "mistral", "prompt injection", "ai agent", "ai agents", "agentic", "deepseek", "llama"]],
  ["mlops", "ML frameworks & MLOps", "ai", ["pytorch", "tensorflow", "hugging face", "huggingface", "langchain", "llamaindex", "ollama", "vllm", "mlflow", "jupyter", "comfyui", "gradio", "nvidia triton"]],
  ["mcp", "Model Context Protocol", "ai", ["mcp", "model context protocol", "mcp server"]],
  // --- Identity
  ["okta", "Okta", "identity", [], "Okta", ["okta"]],
  ["entra", "Entra ID / Active Directory", "identity", ["entra id", "azure active directory", "active directory", "kerberos", "ldap", "adfs", "domain controller", "group policy"], "Microsoft"],
  ["keycloak", "Keycloak", "identity", ["auth0", "ping identity", "pingfederate", "onelogin", "cyberark", "beyondtrust", "saml", "oauth", "openid connect", "single sign-on"]],
  // --- Virtualization
  ["vmware", "VMware / Broadcom", "virtualization", ["esxi", "vcenter", "vsphere", "vmware workstation", "vmware fusion", "vmware tools", "aria operations", "vcf", "nsx", "vrealize", "broadcom"], "Broadcom", ["vmware", "broadcom"]],
  ["hyperv", "Hyper-V", "virtualization", ["hyper-v"], "Microsoft"],
  ["proxmox", "Proxmox / KVM / Xen", "virtualization", ["proxmox", "qemu", "kvm", "xen", "virtualbox", "libvirt", "nutanix"]],
  // --- Mobile / messaging
  ["mobile_apps", "Mobile apps & messaging", "mobile", ["whatsapp", "telegram", "signal messenger", "imessage", "wechat", "tiktok", "mobile app", "spyware", "pegasus"]],
  ["samsung", "Samsung", "mobile", ["galaxy", "exynos"], "Samsung", ["samsung"]],
  ["chipsets", "Mobile chipsets", "mobile", ["qualcomm", "snapdragon", "mediatek", "unisoc", "arm mali", "mali gpu", "powervr"]],
  // --- IoT / ICS
  ["ics", "ICS / SCADA / OT", "iot_ics", ["ics", "scada", "plc", "hmi", "industrial control", "operational technology", "modbus", "simatic", "rockwell", "allen-bradley", "schneider electric", "abb", "mitsubishi electric", "honeywell", "moxa", "emerson", "yokogawa", "delta electronics", "johnson controls", "siemens", "ge vernova"], undefined, ["siemens", "schneider-electric", "rockwellautomation", "moxa", "abb", "mitsubishielectric", "honeywell"]],
  ["iot", "IoT & cameras", "iot_ics", ["iot", "hikvision", "dahua", "ip camera", "smart tv", "dvr", "nvr", "firmware update"], undefined, ["hikvision", "dahua"]],
  ["automotive", "Automotive", "iot_ics", ["automotive", "tesla", "ev charger", "infotainment", "can bus"]],
  ["medical", "Medical devices", "iot_ics", ["medical device", "infusion pump", "healthcare device"]],
  // --- Hardware
  ["intel", "Intel", "hardware", ["intel cpu", "intel processors", "intel me", "intel sgx"], "Intel", ["intel"]],
  ["amd", "AMD", "hardware", ["amd cpu", "ryzen", "epyc", "radeon"], "AMD", ["amd"]],
  ["nvidia", "NVIDIA", "hardware", ["nvidia gpu", "cuda", "geforce"], "NVIDIA", ["nvidia"]],
  ["firmware", "UEFI / BIOS / firmware", "hardware", ["uefi", "bios", "secure boot", "bootloader", "tpm", "bmc", "ipmi", "supermicro", "dell", "lenovo", "hp", "hpe", "ilo", "idrac", "spectre", "rowhammer"]],
  // --- Enterprise apps
  ["sap", "SAP", "enterprise", ["netweaver", "sap netweaver", "s/4hana", "sap businessobjects"], "SAP", ["sap"]],
  ["oracle_apps", "Oracle (apps & middleware)", "enterprise", ["oracle", "weblogic", "e-business suite", "oracle ebs", "peoplesoft", "jd edwards", "fusion middleware", "oracle critical patch update", "mysql enterprise"], "Oracle", ["oracle"]],
  ["exchange", "Microsoft Exchange", "enterprise", ["exchange server", "microsoft exchange", "proxylogon", "proxyshell"], "Microsoft"],
  ["sharepoint", "SharePoint", "enterprise", ["sharepoint server", "toolshell"], "Microsoft"],
  ["office", "Microsoft Office", "enterprise", ["microsoft office", "excel", "powerpoint", "outlook", "visio"], "Microsoft"],
  ["adobe", "Adobe", "enterprise", ["acrobat", "acrobat reader", "coldfusion", "photoshop", "adobe experience manager", "aem", "illustrator"], "Adobe", ["adobe"]],
  ["solarwinds", "SolarWinds", "enterprise", ["serv-u", "web help desk"], "SolarWinds", ["solarwinds"]],
  ["manageengine", "Zoho ManageEngine", "enterprise", ["manageengine", "zoho", "servicedesk plus", "adselfservice"], "Zoho", ["zohocorp"]],
  ["rmm", "RMM & IT management", "enterprise", ["kaseya", "connectwise", "screenconnect", "n-able", "teamviewer", "anydesk", "simplehelp", "rmm", "remote monitoring", "sccm", "intune"]],
  ["trimble", "ERP & business apps", "enterprise", ["erp", "netsuite", "workday", "dynamics 365", "epicor"]],
  // --- Storage / backup / file transfer
  ["veeam", "Veeam / Backup", "storage", ["veeam", "veeam backup", "commvault", "veritas", "netbackup", "arcserve", "rubrik", "cohesity"], undefined, ["veeam", "commvault"]],
  ["nas_vendors", "NAS (Synology / QNAP)", "storage", ["synology", "qnap", "netapp", "ontap", "storagegrid", "truenas", "western digital"], undefined, ["synology", "qnap", "netapp"]],
  ["filetransfer", "Managed file transfer", "storage", ["moveit", "goanywhere", "crushftp", "cleo", "vltrader", "wing ftp", "sftp", "ftp server", "accellion", "kiteworks"], undefined, ["progress", "fortra", "crushftp"]],
  // --- Security products
  ["endpoint_sec", "Endpoint security / AV", "security", ["crowdstrike", "microsoft defender", "trend micro", "apex one", "sophos", "eset", "kaspersky", "sentinelone", "symantec", "mcafee", "trellix", "bitdefender", "malwarebytes", "antivirus", "edr"], undefined, ["trendmicro", "sophos", "eset", "kaspersky", "crowdstrike"]],
  ["siem", "SIEM / security tools", "security", ["siem", "wazuh", "qradar", "security onion", "fortisiem"]],
  // --- Email / communications
  ["email", "Email servers & clients", "email", ["zimbra", "roundcube", "exim", "postfix", "sendmail", "dovecot", "smtp", "imap", "email gateway", "barracuda esg", "mail server", "outlook"]],
  ["voip", "VoIP / UC", "email", ["voip", "asterisk", "freepbx", "3cx", "avaya", "mitel", "microsoft teams", "webex"]],
];

export const TECHS: Tech[] = T.map(([id, label, family, aliases, vendor, cpeVendors]) => ({
  id,
  label,
  family,
  aliases,
  vendor,
  cpeVendors,
}));

export const TECH_BY_ID: Map<string, Tech> = new Map(TECHS.map((t) => [t.id, t]));
export const FAMILY_BY_ID: Map<string, Family> = new Map(FAMILIES.map((f) => [f.id, f]));

/** GHSA / OSV ecosystem name -> taxonomy tech id (+ language tech). */
export const ECOSYSTEM_TECHS: Record<string, string[]> = {
  npm: ["npm", "nodejs"],
  pip: ["pypi", "python"],
  pypi: ["pypi", "python"],
  maven: ["maven", "java"],
  nuget: ["nuget", "dotnet"],
  go: ["golang_pkg", "golang"],
  rubygems: ["rubygems", "ruby"],
  composer: ["php"],
  rust: ["crates", "rust"],
  "crates.io": ["crates", "rust"],
  erlang: ["hex"],
  actions: ["actions", "github"],
  pub: ["pub"],
  swift: ["swift_pkg"],
};

/** Display names for ecosystems. */
export const ECOSYSTEM_LABELS: Record<string, string> = {
  npm: "npm",
  pip: "PyPI",
  maven: "Maven",
  nuget: "NuGet",
  go: "Go",
  rubygems: "RubyGems",
  composer: "Composer",
  rust: "crates.io",
  erlang: "Hex",
  actions: "GitHub Actions",
  pub: "Pub",
  swift: "Swift",
  other: "Other",
};

/**
 * Canonical vendor names. Keys are lowercase with non-alphanumerics removed, so
 * "Palo Alto Networks", "paloaltonetworks" and "palo_alto_networks" all collapse.
 */
const VENDOR_CANON: Record<string, string> = {
  microsoft: "Microsoft",
  msrc: "Microsoft",
  google: "Google",
  apple: "Apple",
  cisco: "Cisco",
  fortinet: "Fortinet",
  paloaltonetworks: "Palo Alto Networks",
  paloalto: "Palo Alto Networks",
  ivanti: "Ivanti",
  citrix: "Citrix",
  juniper: "Juniper Networks",
  junipernetworks: "Juniper Networks",
  sonicwall: "SonicWall",
  f5: "F5",
  f5networks: "F5",
  vmware: "Broadcom (VMware)",
  broadcom: "Broadcom (VMware)",
  oracle: "Oracle",
  sap: "SAP",
  sapse: "SAP",
  adobe: "Adobe",
  mozilla: "Mozilla",
  linux: "Linux",
  canonical: "Canonical",
  debian: "Debian",
  redhat: "Red Hat",
  atlassian: "Atlassian",
  gitlab: "GitLab",
  jenkins: "Jenkins",
  github: "GitHub",
  apache: "Apache",
  apachesoftwarefoundation: "Apache",
  wordpress: "WordPress",
  drupal: "Drupal",
  joomla: "Joomla",
  samsung: "Samsung",
  qualcomm: "Qualcomm",
  intel: "Intel",
  amd: "AMD",
  nvidia: "NVIDIA",
  siemens: "Siemens",
  schneiderelectric: "Schneider Electric",
  hikvision: "Hikvision",
  dlink: "D-Link",
  tplink: "TP-Link",
  zyxel: "Zyxel",
  netgear: "Netgear",
  hpe: "HPE",
  hewlettpackardenterprise: "HPE",
  hewlettpackardenterprisehpe: "HPE",
  hp: "HP",
  dell: "Dell",
  lenovo: "Lenovo",
  zohocorp: "Zoho",
  zoho: "Zoho",
  solarwinds: "SolarWinds",
  progress: "Progress",
  progresssoftware: "Progress",
  fortra: "Fortra",
  veeam: "Veeam",
  kubernetes: "Kubernetes",
  docker: "Docker",
  cloudflare: "Cloudflare",
  amazon: "Amazon",
  aws: "Amazon",
  checkpoint: "Check Point",
  trendmicro: "Trend Micro",
  sophos: "Sophos",
  connectwise: "ConnectWise",
  kaseya: "Kaseya",
  synology: "Synology",
  qnap: "QNAP",
  netapp: "NetApp",
  elastic: "Elastic",
  grafana: "Grafana Labs",
  hashicorp: "HashiCorp",
  jetbrains: "JetBrains",
  mitel: "Mitel",
  zimbra: "Zimbra",
  synacor: "Zimbra",
  crushftp: "CrushFTP",
  commvault: "Commvault",
  mikrotik: "MikroTik",
  ubiquiti: "Ubiquiti",
  arista: "Arista",
  huawei: "Huawei",
  openbsd: "OpenBSD",
  openssl: "OpenSSL",
  php: "PHP",
  nodejs: "Node.js",
  python: "Python",
  golang: "Go",
};

export function canonicalVendor(v: string | null | undefined): string | null {
  if (!v) return null;
  const trimmed = v.trim();
  if (!trimmed) return null;
  const key = trimmed.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (VENDOR_CANON[key]) return VENDOR_CANON[key];
  // Title-case CPE-style names: "acme_corp" -> "Acme Corp"
  if (/^[a-z0-9_\-]+$/.test(trimmed)) {
    return trimmed
      .split(/[_\-]+/)
      .filter(Boolean)
      .map((w) => w[0].toUpperCase() + w.slice(1))
      .join(" ");
  }
  return trimmed;
}
