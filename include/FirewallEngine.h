/*
 * ================================================================
 *  Firewall.h — Core Firewall Engine
 *
 *  The multi-layer packet filtering pipeline:
 *
 *  Packet arrives
 *      ↓
 *  Layer 1: Whitelist check (HashMap O(1))
 *      ↓ not whitelisted
 *  Layer 2: Blacklist check (HashMap O(1))
 *      ↓ not blacklisted
 *  Layer 3: IP Prefix check (Trie O(m))
 *      ↓ no prefix match
 *  Layer 4: Stateful inspection (HashMap O(1))
 *      ↓
 *  Layer 5: ACL Rule matching (AVL Tree O(log n))
 *      ↓ no rule matched
 *  Layer 6: Intrusion detection (HashMap O(1))
 *      ↓
 *  Default: BLOCK (deny all by default)
 * ================================================================
 */

#pragma once
#include "firewall.h"
#include "Trie.h"
#include "AVLTree.h"
#include "Logger.h"
#include "IDS.h"

class Firewall {
private:
    IPFilter         ipFilter;
    Trie             prefixTrie;
    AVLTree          ruleTree;
    NetworkLogger    logger;
    IntrusionDetector ids;
    FirewallStats    stats;

    /* Stateful connection tracking */
    unordered_map<string, ConnState> connTable;
    mutex connMutex;

    int nextRuleId  = 1;
    int nextPacketId= 1;

    /* ── Generate connection key ─────────────────────────── */
    string connKey(const Packet& p) const {
        return p.src_ip + ":" + to_string(p.src_port) +
               "->" + p.dst_ip + ":" + to_string(p.dst_port);
    }

    /* ── Stateful check ──────────────────────────────────── */
    bool isEstablishedConn(const Packet& pkt) {
        lock_guard<mutex> lock(connMutex);
        string key = connKey(pkt);
        auto it = connTable.find(key);
        if (it != connTable.end() && it->second.active) {
            it->second.last_seen = (long)time(nullptr);
            return true;
        }
        return false;
    }

    void recordConnection(const Packet& pkt) {
        lock_guard<mutex> lock(connMutex);
        ConnState cs;
        cs.src_ip           = pkt.src_ip;
        cs.dst_ip           = pkt.dst_ip;
        cs.src_port         = pkt.src_port;
        cs.dst_port         = pkt.dst_port;
        cs.protocol         = pkt.protocol;
        cs.established_time = (long)time(nullptr);
        cs.last_seen        = cs.established_time;
        cs.active           = true;
        connTable[connKey(pkt)] = cs;
    }

    void seedDefaultRules() {
        /* Block Telnet (insecure) */
        Rule r1; r1.id=1; r1.priority=10;
        r1.src_ip="*"; r1.dst_ip="*";
        r1.src_port=0; r1.dst_port=23;
        r1.protocol=TCP; r1.direction=BOTH;
        r1.action=BLOCK; r1.description="Block Telnet";
        ruleTree.insertRule(r1);

        /* Allow HTTP */
        Rule r2; r2.id=2; r2.priority=20;
        r2.src_ip="*"; r2.dst_ip="*";
        r2.src_port=0; r2.dst_port=80;
        r2.protocol=TCP; r2.direction=BOTH;
        r2.action=ALLOW; r2.description="Allow HTTP";
        ruleTree.insertRule(r2);

        /* Allow HTTPS */
        Rule r3; r3.id=3; r3.priority=21;
        r3.src_ip="*"; r3.dst_ip="*";
        r3.src_port=0; r3.dst_port=443;
        r3.protocol=TCP; r3.direction=BOTH;
        r3.action=ALLOW; r3.description="Allow HTTPS";
        ruleTree.insertRule(r3);

        /* Block SSH from unknown */
        Rule r4; r4.id=4; r4.priority=30;
        r4.src_ip="*"; r4.dst_ip="*";
        r4.src_port=0; r4.dst_port=22;
        r4.protocol=TCP; r4.direction=INBOUND;
        r4.action=BLOCK; r4.description="Block SSH inbound";
        ruleTree.insertRule(r4);

        /* Allow DNS */
        Rule r5; r5.id=5; r5.priority=15;
        r5.src_ip="*"; r5.dst_ip="*";
        r5.src_port=0; r5.dst_port=53;
        r5.protocol=UDP; r5.direction=BOTH;
        r5.action=ALLOW; r5.description="Allow DNS";
        ruleTree.insertRule(r5);

        nextRuleId = 6;
    }

    void seedDefaultBlacklist() {
        ipFilter.addToBlacklist("192.168.100.1",  "Known attacker");
        ipFilter.addToBlacklist("10.0.0.99",      "Malicious bot");
        ipFilter.addToBlacklist("172.16.254.254", "Blocked range host");
        prefixTrie.insert("192.168.100", "Malicious subnet");
        prefixTrie.insert("10.10.10",    "Internal restricted");
    }

    void seedDefaultWhitelist() {
        ipFilter.addToWhitelist("127.0.0.1",   "Localhost");
        ipFilter.addToWhitelist("10.0.0.1",    "Gateway");
        ipFilter.addToWhitelist("8.8.8.8",     "Google DNS");
        ipFilter.addToWhitelist("1.1.1.1",     "Cloudflare DNS");
    }

public:
    Firewall() {
        stats.start_time = (long)time(nullptr);
        seedDefaultRules();
        seedDefaultBlacklist();
        seedDefaultWhitelist();
        cout << C_BGREEN
             << "  [OK] Firewall initialised with default rules.\n"
             << C_RESET;
    }

    /* ════════════════════════════════════════════════════
     *  CORE: Process one packet through all layers
     * ════════════════════════════════════════════════════ */
    Verdict processPacket(Packet& pkt, string& reason,
                          int& matched_rule)
    {
        pkt.id = nextPacketId++;
        stats.total_packets++;
        stats.bytes_processed += pkt.size;

        Verdict verdict;
        matched_rule = -1;

        /* Layer 1: Whitelist */
        if (ipFilter.isWhitelisted(pkt.src_ip)) {
            verdict = VERDICT_ALLOW_WHITELIST;
            reason  = "IP whitelisted: " + pkt.src_ip;
            stats.allowed++;
            stats.whitelist_hits++;
            recordConnection(pkt);
            logger.log(pkt, verdict, reason);
            return verdict;
        }

        /* Layer 2: Blacklist */
        if (ipFilter.isBlacklisted(pkt.src_ip)) {
            verdict = VERDICT_BLOCK_BLACKLIST;
            reason  = "IP blacklisted: " +
                      ipFilter.blacklistReason(pkt.src_ip);
            stats.blocked++;
            stats.blacklist_hits++;
            logger.log(pkt, verdict, reason);
            return verdict;
        }

        /* Layer 3: IP Prefix (Trie) */
        string matched_prefix;
        if (prefixTrie.matchesPrefix(pkt.src_ip, matched_prefix)) {
            verdict = VERDICT_BLOCK_PREFIX;
            reason  = "Blocked prefix: " + matched_prefix;
            stats.blocked++;
            logger.log(pkt, verdict, reason);
            return verdict;
        }

        /* Layer 4: Stateful inspection */
        if (isEstablishedConn(pkt)) {
            verdict = VERDICT_ALLOW;
            reason  = "Established connection";
            stats.allowed++;
            logger.log(pkt, verdict, reason);
            return verdict;
        }

        /* Layer 5: ACL Rule matching (AVL Tree) */
        Rule matched;
        if (ruleTree.matchPacket(pkt, matched)) {
            matched_rule = matched.id;
            stats.rule_hits++;
            if (matched.action == ALLOW) {
                verdict = VERDICT_ALLOW_RULE;
                reason  = "Rule #" + to_string(matched.id) +
                          ": " + matched.description;
                stats.allowed++;
                recordConnection(pkt);
            } else {
                verdict = VERDICT_BLOCK_RULE;
                reason  = "Rule #" + to_string(matched.id) +
                          ": " + matched.description;
                stats.blocked++;
            }
            logger.log(pkt, verdict, reason, matched.id);
            return verdict;
        }

        /* Layer 6: Intrusion detection */
        string alert;
        if (ids.inspect(pkt, alert)) {
            ipFilter.addToBlacklist(pkt.src_ip,
                                    "Auto-blocked: " + alert);
            verdict = VERDICT_BLOCK_INTRUSION;
            reason  = alert;
            stats.blocked++;
            stats.intrusion_alerts++;
            logger.log(pkt, verdict, reason);
            return verdict;
        }

        /* Default: BLOCK (deny by default policy) */
        verdict = VERDICT_BLOCK_RULE;
        reason  = "No matching rule — default deny";
        stats.blocked++;
        logger.log(pkt, verdict, reason);
        return verdict;
    }

    /* ════════════════════════════════════════════════════
     *  Batch packet processing with threading
     * ════════════════════════════════════════════════════ */
    void processBatch(vector<Packet>& packets)
    {
        cout << "\n  " << C_BCYAN
             << "Processing " << packets.size()
             << " packets...\n" C_RESET;

        auto start = chrono::high_resolution_clock::now();
        int  allowed = 0, blocked = 0;

        for (auto& pkt : packets) {
            string  reason;
            int     rule_id;
            Verdict v = processPacket(pkt, reason, rule_id);
            bool ok = (v == VERDICT_ALLOW ||
                       v == VERDICT_ALLOW_WHITELIST ||
                       v == VERDICT_ALLOW_RULE);
            if (ok) allowed++; else blocked++;
        }

        auto end = chrono::high_resolution_clock::now();
        double ms = chrono::duration<double, milli>(
                    end - start).count();

        cout << "  " << C_BGREEN << "Allowed: " << allowed
             << C_RESET << "  "
             << C_BRED << "Blocked: " << blocked << C_RESET
             << "\n  Time: " << C_BYELLOW << fixed
             << setprecision(3) << ms << " ms"
             << C_RESET << "  Throughput: " << C_BCYAN
             << (int)(packets.size() / (ms / 1000.0))
             << " packets/sec\n" C_RESET;
    }

    /* ════════════════════════════════════════════════════
     *  Display methods
     * ════════════════════════════════════════════════════ */
    void displayStats() const {
        long uptime = (long)time(nullptr) - stats.start_time;
        cout << "\n  " << C_BOLD C_BCYAN
             << "FIREWALL STATISTICS\n" C_RESET;
        cout << "  " << string(45, '-') << "\n";
        cout << "  Uptime           : " << uptime << " seconds\n";
        cout << "  Total Packets    : "
             << C_BWHITE << stats.total_packets << C_RESET << "\n";
        cout << "  Allowed          : "
             << C_BGREEN << stats.allowed << C_RESET << "\n";
        cout << "  Blocked          : "
             << C_BRED   << stats.blocked << C_RESET << "\n";
        cout << "  Blacklist Hits   : "
             << stats.blacklist_hits << "\n";
        cout << "  Whitelist Hits   : "
             << stats.whitelist_hits << "\n";
        cout << "  Rule Hits        : "
             << stats.rule_hits << "\n";
        cout << "  Intrusion Alerts : "
             << C_BRED << stats.intrusion_alerts << C_RESET << "\n";
        cout << "  Bytes Processed  : "
             << stats.bytes_processed << "\n";
        if (stats.total_packets > 0) {
            double block_rate = 100.0 * stats.blocked /
                                stats.total_packets;
            cout << "  Block Rate       : "
                 << fixed << setprecision(1)
                 << block_rate << "%\n";
        }
        cout << "\n  AVL Tree height  : "
             << ruleTree.getHeight() << "\n";
        cout << "  Active rules     : "
             << ruleTree.getCount() << "\n";
        cout << "  Blacklisted IPs  : "
             << ipFilter.blacklistSize() << "\n";
        cout << "  Prefix blocks    : "
             << prefixTrie.getCount() << "\n";
        cout << "  Active conns     : "
             << connTable.size() << "\n";
    }

    void displayRules() const {
        auto rules = ruleTree.getAllRules();
        cout << "\n  Firewall Rules (AVL Tree — sorted by priority):\n";
        cout << "  " << left
             << setw(6)  << "ID"
             << setw(10) << "Priority"
             << setw(16) << "Src IP"
             << setw(16) << "Dst IP"
             << setw(8)  << "DstPort"
             << setw(8)  << "Proto"
             << setw(8)  << "Action"
             << "Description\n";
        cout << "  " << string(85, '-') << "\n";

        for (auto& r : rules) {
            cout << "  " << setw(6)  << r.id
                 << setw(10) << r.priority
                 << setw(16) << r.src_ip
                 << setw(16) << r.dst_ip
                 << setw(8)  << r.dst_port
                 << setw(8)  << r.protocol;
            if (r.action == ALLOW)
                cout << C_BGREEN << setw(8) << "ALLOW" << C_RESET;
            else
                cout << C_BRED   << setw(8) << "BLOCK" << C_RESET;
            cout << r.description << "\n";
        }
    }

    void displayLog(int limit = 20) { logger.display(limit); }
    void displayBlacklist()  { ipFilter.displayBlacklist(); }
    void displayWhitelist()  { ipFilter.displayWhitelist(); }
    void displayPrefixes()   { prefixTrie.display(); }
    void displayAlerts()     { ids.displayAlerts(); }
    void displayActivity()   { ids.displayActivity(); }

    /* ── Management methods ──────────────────────────────── */
    void addToBlacklist(const string& ip, const string& reason) {
        ipFilter.addToBlacklist(ip, reason);
    }
    void addToWhitelist(const string& ip, const string& label) {
        ipFilter.addToWhitelist(ip, label);
    }
    void addPrefix(const string& prefix, const string& label) {
        prefixTrie.insert(prefix, label);
    }
    void addRule(Rule r) {
        r.id = nextRuleId++;
        ruleTree.insertRule(r);
    }
    void simulatePortScan(const string& attacker,
                          const string& target) {
        ids.simulatePortScan(attacker, target,
                             ipFilter, logger, stats);
    }
    void simulateDDoS(const string& attacker,
                      const string& target) {
        ids.simulateDDoS(attacker, target,
                         ipFilter, logger, stats);
    }
};
