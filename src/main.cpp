/*
 * ================================================================
 *  main.cpp — Entry point & menu controller
 *  Enterprise Firewall Simulation | C++ DSA Project
 *
 *  Compile:
 *    g++ -Wall -O2 -std=c++17 -Iinclude src/main.cpp -o firewall
 *
 *  Run:
 *    ./firewall      (Linux/Mac)
 *    firewall.exe    (Windows)
 * ================================================================
 */



/* ── Enable ANSI on Windows ─────────────────────────────────── */
#ifdef _WIN32
#include <windows.h>
void enableANSI() {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD  m = 0;
    GetConsoleMode(h, &m);
    SetConsoleMode(h, m | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
}
#else
void enableANSI() {}
#endif
#include "FirewallEngine.h"
/* ── Helpers ─────────────────────────────────────────────────── */
void separator(char ch = '=', int len = 72) {
    cout << "  ";
    for (int i = 0; i < len; i++) putchar(ch);
    cout << "\n";
}

void printHeader() {
    cout << "\n";
    separator('=');
    cout << C_BOLD C_BYELLOW
         << "    🔥  ENTERPRISE FIREWALL SIMULATION  🔥\n" C_RESET;
    cout << C_YELLOW
         << "    HashMap · Trie · AVL Tree · Stateful · IDS | C++\n"
         C_RESET;
    separator('=');
    cout << "\n";
}

void printMenu() {
    cout << "\n";
    separator('=');
    cout << C_BOLD "  FIREWALL CONSOLE\n" C_RESET;
    separator('-');
    cout << C_BCYAN  "  ── Packet Processing ─────────────────────────────\n" C_RESET;
    cout << "   1.  Send Single Packet\n";
    cout << "   2.  Generate & Process Batch (10,000 packets)\n";
    cout << C_BGREEN "  ── IP Management ──────────────────────────────────\n" C_RESET;
    cout << "   3.  Add IP to Blacklist\n";
    cout << "   4.  Add IP to Whitelist\n";
    cout << "   5.  Block IP Prefix / Subnet (Trie)\n";
    cout << C_BYELLOW"  ── Rule Management ────────────────────────────────\n" C_RESET;
    cout << "   6.  Add Firewall Rule\n";
    cout << "   7.  Display All Rules      (AVL Tree sorted)\n";
    cout << C_BLUE   "  ── Monitoring ─────────────────────────────────────\n" C_RESET;
    cout << "   8.  Display Traffic Log\n";
    cout << "   9.  Display Blacklist / Whitelist\n";
    cout << "  10.  Display Blocked Prefixes (Trie)\n";
    cout << "  11.  Display Intrusion Alerts\n";
    cout << "  12.  Display IP Activity Monitor\n";
    cout << "  13.  Display Statistics\n";
    cout << C_BRED   "  ── Attack Simulation ──────────────────────────────\n" C_RESET;
    cout << "  14.  Simulate Port Scan Attack\n";
    cout << "  15.  Simulate DDoS Attack\n";
    cout << C_BWHITE "  ── System ─────────────────────────────────────────\n" C_RESET;
    cout << "  16.  Run Full Demo\n";
    cout << C_RED "   0.  Exit\n" C_RESET;
    separator('=');
    cout << "  Enter choice: ";
}

void clearInput() {
    int c;
    while ((c = getchar()) != '\n' && c != EOF);
}

Protocol promptProtocol() {
    cout << "  Protocol (1=TCP 2=UDP 3=ICMP): ";
    int p; cin >> p; clearInput();
    switch(p) {
        case 2: return UDP;
        case 3: return ICMP;
        default: return TCP;
    }
}

Direction promptDirection() {
    cout << "  Direction (0=Inbound 1=Outbound): ";
    int d; cin >> d; clearInput();
    return (d == 1) ? OUTBOUND : INBOUND;
}

Packet promptPacket() {
    Packet pkt;
    cout << "\n  Source IP      : "; getline(cin, pkt.src_ip);
    cout << "  Destination IP : "; getline(cin, pkt.dst_ip);
    cout << "  Source Port    : "; cin >> pkt.src_port; clearInput();
    cout << "  Dest Port      : "; cin >> pkt.dst_port; clearInput();
    pkt.protocol  = promptProtocol();
    pkt.direction = promptDirection();
    cout << "  Packet Size(B) : "; cin >> pkt.size; clearInput();
    pkt.timestamp = (long)time(nullptr);
    return pkt;
}

void printVerdict(Verdict v, const string& reason,
                  const Packet& pkt)
{
    bool allowed = (v == VERDICT_ALLOW ||
                    v == VERDICT_ALLOW_WHITELIST ||
                    v == VERDICT_ALLOW_RULE);
    cout << "\n";
    separator('-');
    cout << "  Packet: " << pkt.src_ip << ":"
         << pkt.src_port << " → "
         << pkt.dst_ip   << ":" << pkt.dst_port
         << " [" << pkt.protoStr() << "]\n";

    if (allowed)
        cout << "  Verdict: " << C_BGREEN << "✓ ALLOW" << C_RESET << "\n";
    else
        cout << "  Verdict: " << C_BRED   << "✗ BLOCK" << C_RESET << "\n";

    cout << "  Reason : " << reason << "\n";
    separator('-');
}

/* ── Generate random test packets ───────────────────────────── */
vector<Packet> generatePackets(int count) {
    vector<Packet> packets;
    mt19937 rng(chrono::steady_clock::now()
                .time_since_epoch().count());

    vector<string> ips = {
        "192.168.1.1",  "10.0.0.5",    "172.16.0.1",
        "8.8.8.8",      "1.1.1.1",     "192.168.100.1",
        "203.0.113.5",  "198.51.100.1","10.0.0.99",
        "127.0.0.1",    "45.33.32.156","23.185.0.1"
    };

    vector<int> ports = {80, 443, 22, 23, 53, 3306,
                         8080, 8443, 21, 25, 3389, 5432};

    for (int i = 0; i < count; i++) {
        Packet p;
        p.src_ip   = ips[rng() % ips.size()];
        p.dst_ip   = "10.0.0.1";
        p.src_port = 1024 + (rng() % 60000);
        p.dst_port = ports[rng() % ports.size()];
        p.protocol = (rng() % 2 == 0) ? TCP : UDP;
        p.direction= INBOUND;
        p.size     = 64 + (rng() % 1436);
        p.timestamp= (long)time(nullptr);
        packets.push_back(p);
    }
    return packets;
}

/* ── Full demo ───────────────────────────────────────────────── */
void runDemo(Firewall& fw) {
    cout << "\n" << C_BOLD C_BCYAN
         << "  ══ FULL DEMO — Testing all 6 firewall layers ══\n"
         << C_RESET;

    struct TestCase {
        string src_ip, dst_ip, desc;
        int    src_port, dst_port;
        Protocol proto;
        Direction dir;
    };

    vector<TestCase> tests = {
        {"8.8.8.8",        "10.0.0.1", "Whitelisted Google DNS",
         54321, 53, UDP, INBOUND},
        {"192.168.100.1",  "10.0.0.1", "Blacklisted attacker",
         12345, 80, TCP, INBOUND},
        {"192.168.100.55", "10.0.0.1", "Blocked subnet prefix",
         23456, 443, TCP, INBOUND},
        {"203.0.113.5",    "10.0.0.1", "HTTP traffic — rule match",
         54321, 80, TCP, INBOUND},
        {"203.0.113.5",    "10.0.0.1", "Telnet — should be blocked",
         54321, 23, TCP, INBOUND},
        {"45.33.32.156",   "10.0.0.1", "Unknown IP default deny",
         54321, 9999, TCP, INBOUND},
    };

    for (auto& t : tests) {
        Packet pkt;
        pkt.src_ip   = t.src_ip;
        pkt.dst_ip   = t.dst_ip;
        pkt.src_port = t.src_port;
        pkt.dst_port = t.dst_port;
        pkt.protocol = t.proto;
        pkt.direction= t.dir;
        pkt.size     = 512;
        pkt.timestamp= (long)time(nullptr);

        cout << "\n  Test: " << C_BYELLOW << t.desc << C_RESET << "\n";

        string  reason;
        int     rule_id;
        Verdict v = fw.processPacket(pkt, reason, rule_id);
        printVerdict(v, reason, pkt);
    }
}

/* ════════════════════════════════════════════════════════════
 *  MAIN
 * ════════════════════════════════════════════════════════════ */
int main() {
    enableANSI();
    printHeader();

    Firewall fw;
    cout << "\n";

    int choice;
    do {
        printMenu();
        if (!(cin >> choice)) { cin.clear(); clearInput(); continue; }
        clearInput();
        cout << "\n";

        switch (choice) {

        case 1: {
            separator('=');
            cout << C_BOLD "  SEND PACKET\n" C_RESET;
            separator('-');
            Packet pkt = promptPacket();
            string reason; int rule_id;
            Verdict v = fw.processPacket(pkt, reason, rule_id);
            printVerdict(v, reason, pkt);
            break;
        }

        case 2: {
            separator('=');
            cout << C_BOLD "  BATCH PROCESSING — 10,000 packets\n" C_RESET;
            separator('-');
            auto packets = generatePackets(10000);
            fw.processBatch(packets);
            break;
        }

        case 3: {
            string ip, reason;
            cout << "  IP to blacklist : "; getline(cin, ip);
            cout << "  Reason          : "; getline(cin, reason);
            fw.addToBlacklist(ip, reason);
            cout << C_BGREEN "  [OK] " << ip
                 << " added to blacklist.\n" C_RESET;
            break;
        }

        case 4: {
            string ip, label;
            cout << "  IP to whitelist : "; getline(cin, ip);
            cout << "  Label           : "; getline(cin, label);
            fw.addToWhitelist(ip, label);
            cout << C_BGREEN "  [OK] " << ip
                 << " added to whitelist.\n" C_RESET;
            break;
        }

        case 5: {
            string prefix, label;
            cout << "  IP prefix to block (e.g. 192.168.1): ";
            getline(cin, prefix);
            cout << "  Label: "; getline(cin, label);
            fw.addPrefix(prefix, label);
            cout << C_BGREEN "  [OK] Prefix '"
                 << prefix << "' added to Trie.\n" C_RESET;
            break;
        }

        case 6: {
            Rule r;
            cout << "  Priority (lower = higher priority): ";
            cin >> r.priority; clearInput();
            cout << "  Src IP (* for any): "; getline(cin, r.src_ip);
            cout << "  Dst IP (* for any): "; getline(cin, r.dst_ip);
            cout << "  Dst Port (0=any)  : ";
            cin >> r.dst_port; clearInput();
            r.protocol  = promptProtocol();
            r.direction = promptDirection();
            cout << "  Action (0=ALLOW 1=BLOCK): ";
            int a; cin >> a; clearInput();
            r.action = (a == 1) ? BLOCK : ALLOW;
            cout << "  Description: "; getline(cin, r.description);
            r.src_port = 0;
            fw.addRule(r);
            cout << C_BGREEN "  [OK] Rule added.\n" C_RESET;
            break;
        }

        case 7:  fw.displayRules();    break;
        case 8:  fw.displayLog(30);    break;
        case 9:  fw.displayBlacklist();
                 cout << "\n";
                 fw.displayWhitelist(); break;
        case 10: fw.displayPrefixes(); break;
        case 11: fw.displayAlerts();   break;
        case 12: fw.displayActivity(); break;
        case 13: fw.displayStats();    break;

        case 14: {
            string attacker, target;
            cout << "  Attacker IP : "; getline(cin, attacker);
            cout << "  Target IP   : "; getline(cin, target);
            fw.simulatePortScan(attacker, target);
            break;
        }

        case 15: {
            string attacker, target;
            cout << "  Attacker IP : "; getline(cin, attacker);
            cout << "  Target IP   : "; getline(cin, target);
            fw.simulateDDoS(attacker, target);
            break;
        }

        case 16: runDemo(fw); break;

        case 0:
            cout << C_BCYAN
                 << "\n  Firewall shutdown. Goodbye! 🔥\n\n"
                 C_RESET;
            break;

        default:
            cout << C_RED "  Invalid choice.\n" C_RESET;
        }

    } while (choice != 0);

    return 0;
}
