/*
 * ================================================================
 *  Logger.h  — Traffic Log using Linked List
 *  IPFilter.h — Blacklist/Whitelist using HashMap
 * ================================================================
 */

#pragma once
#include "firewall.h"

/* ════════════════════════════════════════════════════════════
 *  NETWORK LOGGER — Linked List of log entries
 *
 *  WHY LINKED LIST?
 *  ─────────────────
 *  Log entries are always appended (O(1) insert at tail).
 *  We display them in order (O(n) traversal).
 *  No random access needed. Linked list is perfect.
 * ════════════════════════════════════════════════════════════ */
class NetworkLogger {
private:
    LogEntry* head;
    LogEntry* tail;
    int       count;
    ofstream  logFile;
    mutex     logMutex;

    string verdictStr(Verdict v) const {
        switch(v) {
            case VERDICT_ALLOW:            return "ALLOW";
            case VERDICT_BLOCK_BLACKLIST:  return "BLOCK(Blacklist)";
            case VERDICT_BLOCK_PREFIX:     return "BLOCK(Prefix)";
            case VERDICT_BLOCK_RULE:       return "BLOCK(Rule)";
            case VERDICT_BLOCK_STATEFUL:   return "BLOCK(Stateful)";
            case VERDICT_BLOCK_INTRUSION:  return "BLOCK(Intrusion)";
            case VERDICT_ALLOW_WHITELIST:  return "ALLOW(Whitelist)";
            case VERDICT_ALLOW_RULE:       return "ALLOW(Rule)";
            default:                       return "UNKNOWN";
        }
    }

public:
    NetworkLogger() : head(nullptr), tail(nullptr), count(0) {
        logFile.open(LOG_FILE, ios::app);
    }

    ~NetworkLogger() {
        LogEntry* curr = head;
        while (curr) {
            LogEntry* tmp = curr->next;
            delete curr;
            curr = tmp;
        }
        if (logFile.is_open()) logFile.close();
    }

    /* ── Log one event  O(1) ──────────────────────────────── */
    void log(const Packet& pkt, Verdict verdict,
             const string& reason, int rule_id = -1)
    {
        lock_guard<mutex> lock(logMutex);

        LogEntry* entry  = new LogEntry();
        entry->timestamp = (long)time(nullptr);
        entry->packet    = pkt;
        entry->verdict   = verdict;
        entry->reason    = reason;
        entry->rule_id   = rule_id;
        entry->next      = nullptr;

        if (!tail) { head = tail = entry; }
        else       { tail->next = entry; tail = entry; }
        count++;

        /* Write to file */
        if (logFile.is_open()) {
            logFile << entry->timestamp << " | "
                    << pkt.src_ip << ":" << pkt.src_port
                    << " -> "
                    << pkt.dst_ip << ":" << pkt.dst_port
                    << " | " << pkt.protoStr()
                    << " | " << verdictStr(verdict)
                    << " | " << reason << "\n";
            logFile.flush();
        }
    }

    /* ── Display recent N log entries  O(n) ──────────────── */
    void display(int limit = 20) const {
        if (!head) {
            cout << C_YELLOW "  No log entries.\n" C_RESET;
            return;
        }

        cout << "  Total log entries: "
             << C_BGREEN << count << C_RESET << "\n\n";
        cout << "  " << left
             << setw(20) << "Source IP:Port"
             << setw(20) << "Dest IP:Port"
             << setw(8)  << "Proto"
             << setw(22) << "Verdict"
             << "Reason\n";

        string sep(85, '-');
        cout << "  " << sep << "\n";

        /* Show last N entries */
        vector<LogEntry*> entries;
        LogEntry* curr = head;
        while (curr) { entries.push_back(curr); curr = curr->next; }

        int start = max(0, (int)entries.size() - limit);
        for (int i = start; i < (int)entries.size(); i++) {
            LogEntry* e = entries[i];
            bool allowed = (e->verdict == VERDICT_ALLOW ||
                           e->verdict == VERDICT_ALLOW_WHITELIST ||
                           e->verdict == VERDICT_ALLOW_RULE);

            cout << "  "
                 << setw(20) << (e->packet.src_ip + ":" +
                                 to_string(e->packet.src_port))
                 << setw(20) << (e->packet.dst_ip + ":" +
                                 to_string(e->packet.dst_port))
                 << setw(8)  << e->packet.protoStr();

            if (allowed)
                cout << C_BGREEN << setw(22)
                     << verdictStr(e->verdict) << C_RESET;
            else
                cout << C_BRED << setw(22)
                     << verdictStr(e->verdict) << C_RESET;

            cout << e->reason << "\n";
        }
    }

    int getCount() const { return count; }
};

/* ════════════════════════════════════════════════════════════
 *  IP FILTER — HashMap based blacklist and whitelist
 *
 *  WHY HASHMAP?
 *  ─────────────
 *  Every packet must be checked against blacklist.
 *  With millions of packets this must be O(1).
 *  HashMap gives average O(1) lookup.
 *  Uses unordered_map (C++ STL) internally.
 * ════════════════════════════════════════════════════════════ */
class IPFilter {
private:
    unordered_map<string, string> blacklist;  /* IP → reason */
    unordered_map<string, string> whitelist;  /* IP → label  */

public:
    /* ── Blacklist operations ─────────────────────────────── */
    void addToBlacklist(const string& ip, const string& reason = "") {
        blacklist[ip] = reason.empty() ? "Manually blocked" : reason;
    }

    bool isBlacklisted(const string& ip) const {
        return blacklist.count(ip) > 0;
    }

    string blacklistReason(const string& ip) const {
        auto it = blacklist.find(ip);
        return (it != blacklist.end()) ? it->second : "";
    }

    void removeFromBlacklist(const string& ip) {
        blacklist.erase(ip);
    }

    /* ── Whitelist operations ─────────────────────────────── */
    void addToWhitelist(const string& ip, const string& label = "") {
        whitelist[ip] = label.empty() ? "Trusted" : label;
    }

    bool isWhitelisted(const string& ip) const {
        return whitelist.count(ip) > 0;
    }

    void removeFromWhitelist(const string& ip) {
        whitelist.erase(ip);
    }

    /* ── Display ──────────────────────────────────────────── */
    void displayBlacklist() const {
        cout << C_BRED "  Blacklisted IPs (" C_RESET
             << blacklist.size() << C_BRED "):\n" C_RESET;
        if (blacklist.empty()) {
            cout << C_YELLOW "  (empty)\n" C_RESET; return;
        }
        for (auto& [ip, reason] : blacklist)
            cout << "  " << C_BRED << left << setw(20)
                 << ip << C_RESET << reason << "\n";
    }

    void displayWhitelist() const {
        cout << C_BGREEN "  Whitelisted IPs (" C_RESET
             << whitelist.size() << C_BGREEN "):\n" C_RESET;
        if (whitelist.empty()) {
            cout << C_YELLOW "  (empty)\n" C_RESET; return;
        }
        for (auto& [ip, label] : whitelist)
            cout << "  " << C_BGREEN << left << setw(20)
                 << ip << C_RESET << label << "\n";
    }

    int blacklistSize() const { return (int)blacklist.size(); }
    int whitelistSize() const { return (int)whitelist.size(); }
};
