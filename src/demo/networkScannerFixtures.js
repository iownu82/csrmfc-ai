/**
 * CSRMFC AI — Network Scanner DEMO fixtures (sales demo / dev only)
 *
 * Simulated targets, port results, STIG results and scan-log text for the
 * Network Scanner's demo mode. NOT real scan data.
 *
 * Production builds (no VITE_DEMO_MODE=1) alias this module to
 * networkScannerFixtures.stub.js via vite.config.js, so none of this
 * content ships in the customer bundle. CI greps dist/ to enforce it.
 */

export const SAMPLE_TARGETS = [
  { id:1, ip:"10.1.10.1",   type:"juniper",   label:"RTR-CORE-01",   enabled:true  },
  { id:2, ip:"10.1.20.1",   type:"cisco9300", label:"SW-DIST-01",    enabled:true  },
  { id:3, ip:"10.1.20.2",   type:"cisco9300", label:"SW-DIST-02",    enabled:true  },
  { id:4, ip:"10.0.0.1",    type:"paloalto",  label:"FW-PERIMETER",  enabled:true  },
  { id:5, ip:"10.1.10.5",   type:"juniper",   label:"RTR-EDGE-01",   enabled:false },
  { id:6, ip:"10.0.0.2",    type:"paloalto",  label:"FW-DMZ",        enabled:false },
];

// ── STIG findings database (realistic DoD findings per device type) ────────
export const STIG_CHECKS = {
  juniper: [
    { id:"V-214518", cat:"I",  control:"SC-8",  title:"Juniper router must use encryption for all access",                          check:"Is SSH v2 the only protocol for management access? Is Telnet disabled?",                   pass:false, finding:"Telnet service detected on mgmt interface ge-0/0/0 — plaintext admin access possible" },
    { id:"V-214519", cat:"II", control:"AC-17", title:"Juniper router must require authentication for all management access",       check:"Is RADIUS/TACACS+ configured for all admin authentication?",                              pass:true,  finding:null },
    { id:"V-214520", cat:"II", control:"AU-2",  title:"Juniper router must produce audit records",                                  check:"Is syslog configured to forward logs to an authorized log server?",                       pass:true,  finding:null },
    { id:"V-214521", cat:"II", control:"CM-6",  title:"Juniper router must be configured with DoD login banner",                   check:"Does the login banner contain the required DoD warning text?",                           pass:false, finding:"Login banner missing required DoD warning language — current banner: 'Unauthorized access prohibited'" },
    { id:"V-214522", cat:"II", control:"IA-3",  title:"Juniper router must authenticate all routing protocol neighbors",           check:"Is BGP/OSPF configured with MD5 or SHA authentication?",                                 pass:true,  finding:null },
    { id:"V-214523", cat:"III",control:"CM-7",  title:"Juniper router must have unnecessary services disabled",                    check:"Are CDP, LLDP, and other discovery protocols disabled where not required?",               pass:false, finding:"LLDP enabled on external-facing interfaces — device information exposed to adjacent networks" },
    { id:"V-214524", cat:"II", control:"SC-7",  title:"Juniper router must implement filters to block bogon addresses",            check:"Are bogon address filters applied to all external interfaces?",                          pass:true,  finding:null },
    { id:"V-214525", cat:"II", control:"CM-6",  title:"Juniper router must use SNMPv3 with authentication and encryption",        check:"Is SNMP configured with v3, auth-priv mode, and strong passwords?",                      pass:false, finding:"SNMPv2c community string 'public' detected — community string accessible without encryption" },
    { id:"V-214526", cat:"III",control:"AC-2",  title:"Juniper router must enforce session timeout for management sessions",       check:"Is idle session timeout set to 10 minutes or less?",                                     pass:true,  finding:null },
    { id:"V-214527", cat:"II", control:"SI-2",  title:"Juniper router must be running a supported OS version",                    check:"Is JunOS version current with no known critical vulnerabilities?",                       pass:true,  finding:null },
  ],
  cisco9300: [
    { id:"V-220521", cat:"I",  control:"IA-2",  title:"Cisco switch must enforce approved authentication for management",          check:"Is AAA authentication configured with RADIUS/TACACS+ for all access?",                   pass:true,  finding:null },
    { id:"V-220522", cat:"II", control:"AC-8",  title:"Cisco switch must display DoD-approved system use notification banner",    check:"Does login banner contain required DoD warning language?",                               pass:false, finding:"Banner text does not contain required DoD warning. Current: 'Switch01 - Authorized users only'" },
    { id:"V-220523", cat:"II", control:"AU-2",  title:"Cisco switch must log all authentication attempts",                        check:"Is logging enabled and forwarding to a syslog server on TCP 1514?",                      pass:true,  finding:null },
    { id:"V-220524", cat:"II", control:"CM-6",  title:"Cisco switch must use SSH v2 for all management access",                  check:"Is SSHv2 configured? Is Telnet disabled on all VTY lines?",                              pass:true,  finding:null },
    { id:"V-220525", cat:"II", control:"CM-7",  title:"Cisco switch must have unused switch ports disabled",                      check:"Are all unused switch ports in shutdown state and assigned to unused VLAN?",              pass:false, finding:"14 switch ports in active state with no connected devices — Gi1/0/18 through Gi1/0/31 should be shutdown" },
    { id:"V-220526", cat:"II", control:"SC-8",  title:"Cisco switch must enforce VLAN pruning on trunk links",                    check:"Are trunk links configured with explicit VLAN allow lists?",                             pass:false, finding:"Trunk port Gi1/0/48 allows all VLANs (1-4094) — VLAN hopping attack possible" },
    { id:"V-220527", cat:"III",control:"CM-6",  title:"Cisco switch must have spanning tree portfast only on access ports",       check:"Is PortFast restricted to access ports only? Is BPDU guard enabled?",                    pass:true,  finding:null },
    { id:"V-220528", cat:"II", control:"SC-7",  title:"Cisco switch must implement 802.1X port authentication",                  check:"Is 802.1X authentication configured on user-facing ports?",                              pass:false, finding:"802.1X not configured on access VLAN ports — unauthorized devices could connect to network" },
    { id:"V-220529", cat:"II", control:"IA-5",  title:"Cisco switch must use SNMPv3 with authentication and encryption",         check:"Is SNMPv2 disabled? Is SNMPv3 auth-priv configured?",                                   pass:true,  finding:null },
    { id:"V-220530", cat:"III",control:"AU-11", title:"Cisco switch must synchronize its clock using NTP",                       check:"Is NTP configured with an authenticated DoD-approved time source?",                      pass:false, finding:"NTP not configured — system clock unsynchronized, audit timestamps unreliable" },
  ],
  paloalto: [
    { id:"V-228826", cat:"I",  control:"SC-7",  title:"Palo Alto must deny traffic by default",                                  check:"Is the default security policy set to deny-all?",                                        pass:true,  finding:null },
    { id:"V-228827", cat:"II", control:"AU-12", title:"Palo Alto must log all traffic",                                          check:"Is logging enabled on all security policies including the default deny rule?",           pass:false, finding:"Default deny rule has logging disabled — traffic denied without audit trail" },
    { id:"V-228828", cat:"II", control:"AC-17", title:"Palo Alto must implement SSL/TLS inspection",                             check:"Is SSL decryption enabled for inspecting encrypted traffic?",                           pass:true,  finding:null },
    { id:"V-228829", cat:"II", control:"IA-3",  title:"Palo Alto must use certificate-based authentication for admin access",   check:"Is certificate-based admin authentication configured vs password-only?",               pass:false, finding:"Admin account 'admin' uses password-only authentication — certificate-based auth not configured" },
    { id:"V-228830", cat:"II", control:"CM-6",  title:"Palo Alto must have management interface on dedicated network",           check:"Is the management interface on a dedicated out-of-band management network?",           pass:true,  finding:null },
    { id:"V-228831", cat:"II", control:"SC-8",  title:"Palo Alto must use TLS 1.2 or higher for all management",                check:"Is TLS minimum version set to 1.2? Is SSLv3/TLS1.0/1.1 disabled?",                   pass:true,  finding:null },
    { id:"V-228832", cat:"II", control:"AU-2",  title:"Palo Alto must forward logs to an external syslog server",               check:"Is syslog forwarding configured to an authorized log aggregator?",                     pass:true,  finding:null },
    { id:"V-228833", cat:"III",control:"CM-7",  title:"Palo Alto must disable response pages for blocked URLs",                 check:"Are custom block pages configured without revealing internal architecture?",            pass:false, finding:"Default block page reveals Palo Alto vendor and version information to blocked users" },
    { id:"V-228834", cat:"II", control:"SI-3",  title:"Palo Alto must enable threat prevention profiles on all rules",          check:"Is antivirus, anti-spyware, and vulnerability protection applied to all rules?",       pass:false, finding:"Security rule 'Allow-Internal-Users' has no threat prevention profile assigned" },
    { id:"V-228835", cat:"II", control:"AC-4",  title:"Palo Alto must implement application-based policy enforcement",          check:"Is App-ID enabled for all security rules? Are port-based rules prohibited?",           pass:true,  finding:null },
  ],
};

export const SCAN_RESULTS_MOCK = {
  juniper:   [22, 23, 161, 179, 514],           // 23 = Telnet — NOT APPROVED
  cisco9300: [22, 80, 161, 514, 49],             // 80 = HTTP — NOT APPROVED
  paloalto:  [22, 443, 161, 514, 3978, 8080],    // 8080 — NOT APPROVED
};

// ── Scan log messages ──────────────────────────────────────────────────────
export const SCAN_STEPS = [
  { pct:5,  msg:(ip, dt) => `[NMAP] Starting scan against ${ip} (${dt?.label})...` },
  { pct:12, msg:(ip)       => `[NMAP] Host ${ip} is up (0.003s latency)` },
  { pct:20, msg:(ip, dt) => `[NMAP] Scanning ${ip} — 1000 common ports...` },
  { pct:32, msg:(ip, dt) => `[NMAP] Discovered open ports on ${ip}` },
  { pct:40, msg:(ip, dt) => `[SSH]  Initiating SSH connection to ${ip} port 22...` },
  { pct:48, msg:(ip, dt) => `[SSH]  Authentication successful (key-based)` },
  { pct:55, msg:(ip, dt) => `[SSH]  Running show commands — pulling running-config...` },
  { pct:62, msg:(ip, dt) => `[STIG] Parsing configuration against ${dt?.stig}...` },
  { pct:70, msg:(ip, dt) => `[STIG] Checking authentication controls...` },
  { pct:76, msg:(ip, dt) => `[STIG] Checking encryption settings...` },
  { pct:82, msg:(ip, dt) => `[STIG] Checking logging and audit configuration...` },
  { pct:88, msg:(ip, dt) => `[STIG] Checking banner and session controls...` },
  { pct:94, msg:(ip, dt) => `[STIG] Analyzing port compliance...` },
  { pct:100,msg:(ip, dt) => `[DONE] Scan complete — generating findings report` },
];
