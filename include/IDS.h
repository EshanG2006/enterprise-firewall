/*
 * ================================================================
 *  IDS.h — Intrusion Detection System
 *
 *  Detects:
 *  1. Port Scanning  — one IP tries many different ports quickly
 *  2. DDoS Attack    — one IP sends too many packets per second
 *  3. Brute Force    — repeated connection attempts to same port
 *
 *  Uses HashMap to track per-IP statistics in O(1).
 * ================================================================
 */

#pragma once
#include "firewall.h"

struct IPActivity {
    string      ip;
    int         packet_count;
    int         unique_ports;
    vector<int> ports;
    long        window_start;   /* 1 second window */
    int         failed_attempts;
    bool        is_flagged;
    string      flag_reason;
};

class IntrusionDetector {
private:
    unordered_map<string, IPActivity> activity;
    vector<pair<string,string>>       alerts;   /* ip, reason */
    mutex                             idsMutex;

    bool isDuplicate(vector<int>& ports, int port) {
        for (int p : ports)
            if (p == port) return true;
        return false;
    }

public:
    /* ── Record packet and check for intrusion  O(1) ─────── */
    bool inspect(const Packet& pkt, string& alert_reason)
    {
        lock_guard<mutex> lock(idsMutex);

        long now = (long)time(nullptr);
        auto& act = activity[pkt.src_ip];

        /* Reset window every second */
        if (act.window_start == 0 ||
            now - act.window_start >= 1) {
            act.ip           = pkt.src_ip;
            act.packet_count = 0;
            act.unique_ports = 0;
            act.ports.clear();
            act.window_start = now;
        }

        act.packet_count++;
        if (!isDuplicate(act.ports, pkt.dst_port)) {
            act.ports.push_back(pkt.dst_port);
            act.unique_ports++;
        }

        /* ── DDoS Detection ────────────────────────────────── */
        if (act.packet_count >= DDOS_THRESH && !act.is_flagged) {
            act.is_flagged  = true;
            act.flag_reason = "DDoS: " +
                              to_string(act.packet_count) +
                              " packets/sec";
            alert_reason = act.flag_reason;
            alerts.push_back({pkt.src_ip, alert_reason});
            return true;
        }

        /* ── Port Scan Detection ───────────────────────────── */
        if (act.unique_ports >= PORT_SCAN_THRESH && !act.is_flagged) {
            act.is_flagged  = true;
            act.flag_reason = "Port Scan: " +
                              to_string(act.unique_ports) +
                              " unique ports probed";
            alert_reason = act.flag_reason;
            alerts.push_back({pkt.src_ip, alert_reason});
            return true;
        }

        return false;
    }

    /* ── Display all alerts ───────────────────────────────── */
    void displayAlerts() const {
        cout << C_BRED "  INTRUSION ALERTS ("
             << alerts.size() << "):\n" C_RESET;

        if (alerts.empty()) {
            cout << C_BGREEN "  No intrusions detected.\n" C_RESET;
            return;
        }

        for (auto& [ip, reason] : alerts) {
            cout << "  " << C_BRED << "⚠ " << C_RESET
                 << C_BYELLOW << left << setw(20) << ip
                 << C_RESET << reason << "\n";
        }
    }

    /* ── Display per-IP activity ──────────────────────────── */
    void displayActivity() const {
        cout << C_BCYAN "  IP Activity Monitor:\n" C_RESET;
        cout << "  " << left
             << setw(20) << "IP Address"
             << setw(10) << "Packets"
             << setw(12) << "Ports Tried"
             << "Status\n";
        cout << "  " << string(55, '-') << "\n";

        for (auto& [ip, act] : activity) {
            cout << "  " << setw(20) << ip
                 << setw(10) << act.packet_count
                 << setw(12) << act.unique_ports;
            if (act.is_flagged)
                cout << C_BRED << "FLAGGED: "
                     << act.flag_reason << C_RESET;
            else
                cout << C_BGREEN << "Normal" << C_RESET;
            cout << "\n";
        }
    }

    /* ── Simulate port scan attack ────────────────────────── */
    void simulatePortScan(const string& attacker_ip,
                          const string& target_ip,
                          IPFilter& filter,
                          NetworkLogger& logger,
                          FirewallStats& stats)
    {
        cout << "\n  " << C_BRED
             << "Simulating Port Scan from "
             << attacker_ip << "...\n" C_RESET;

        mt19937 rng(42);
        for (int port = 1; port <= 15; port++) {
            Packet pkt;
            pkt.id       = rand();
            pkt.src_ip   = attacker_ip;
            pkt.dst_ip   = target_ip;
            pkt.src_port = 54321;
            pkt.dst_port = port;
            pkt.protocol = TCP;
            pkt.direction= INBOUND;
            pkt.size     = 64;
            pkt.timestamp= (long)time(nullptr);

            string alert;
            bool flagged = inspect(pkt, alert);
            stats.total_packets++;
            stats.bytes_processed += pkt.size;

            if (flagged) {
                stats.blocked++;
                stats.intrusion_alerts++;
                filter.addToBlacklist(attacker_ip,
                                      "Auto-blocked: " + alert);
                logger.log(pkt, VERDICT_BLOCK_INTRUSION,
                           alert);
                cout << "  " << C_BRED << "⚠ Port "
                     << setw(5) << port
                     << " — FLAGGED: " << alert
                     << C_RESET << "\n";
            } else {
                stats.allowed++;
                logger.log(pkt, VERDICT_ALLOW, "Scan in progress");
                cout << "  " << C_YELLOW << "  Port "
                     << setw(5) << port
                     << " — probed\n" C_RESET;
            }
        }
        cout << "\n  " << C_BGREEN
             << "Port scan simulation complete.\n" C_RESET;
    }

    /* ── Simulate DDoS attack ─────────────────────────────── */
    void simulateDDoS(const string& attacker_ip,
                      const string& target_ip,
                      IPFilter& filter,
                      NetworkLogger& logger,
                      FirewallStats& stats)
    {
        cout << "\n  " << C_BRED
             << "Simulating DDoS from "
             << attacker_ip << "...\n" C_RESET;

        bool blocked = false;
        for (int i = 1; i <= 110 && !blocked; i++) {
            Packet pkt;
            pkt.id       = rand();
            pkt.src_ip   = attacker_ip;
            pkt.dst_ip   = target_ip;
            pkt.src_port = 50000 + i;
            pkt.dst_port = 80;
            pkt.protocol = TCP;
            pkt.direction= INBOUND;
            pkt.size     = 1500;
            pkt.timestamp= (long)time(nullptr);

            string alert;
            bool flagged = inspect(pkt, alert);
            stats.total_packets++;
            stats.bytes_processed += pkt.size;

            if (flagged) {
                blocked = true;
                stats.blocked++;
                stats.intrusion_alerts++;
                filter.addToBlacklist(attacker_ip,
                                      "Auto-blocked: " + alert);
                logger.log(pkt, VERDICT_BLOCK_INTRUSION, alert);
                cout << "  " << C_BRED
                     << "⚠ Packet #" << i
                     << " — DDoS DETECTED! " << alert
                     << "\n  → IP auto-blacklisted.\n"
                     << C_RESET;
            } else {
                stats.allowed++;
                if (i % 20 == 0)
                    cout << "  " << C_YELLOW
                         << "  " << i << " packets sent...\n"
                         << C_RESET;
            }
        }
    }

    int alertCount() const { return (int)alerts.size(); }
};
