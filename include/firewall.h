/*
 * ================================================================
 *  firewall.h — Core types & all declarations
 *  Enterprise Firewall Simulation | C++ DSA Project
 * ================================================================
 *
 *  DATA STRUCTURES USED
 *  ────────────────────────────────────────────────────────────
 *  1. HashMap    — O(1) IP blacklist/whitelist lookup
 *  2. Trie       — O(m) IP prefix matching (block ranges)
 *  3. AVL Tree   — Priority ordered firewall rules
 *  4. Queue      — Packet buffer (FIFO processing)
 *  5. Linked List— Traffic log (all events)
 *
 *  COMPLEXITY TABLE
 *  ────────────────────────────────────────────────────────────
 *  Operation                DS Used      Complexity
 *  ──────────────────────   ──────────   ──────────
 *  IP blacklist check       HashMap      O(1)
 *  IP prefix match          Trie         O(m) m=IP length
 *  Rule lookup              AVL Tree     O(log n)
 *  Packet enqueue           Queue        O(1)
 *  Event logging            Linked List  O(1)
 *  Intrusion detection      HashMap      O(1)
 * ================================================================
 */

#pragma once

#include <iostream>
#include <string>
#include <sstream>
#include <vector>
#include <unordered_map>
#include <queue>
#include <thread>
#include <mutex>
#include <chrono>
#include <fstream>
#include <iomanip>
#include <ctime>
#include <algorithm>
#include <atomic>
#include <random>

using namespace std;

/* ── ANSI Colors ────────────────────────────────────────────── */
#define C_RESET   "\x1b[0m"
#define C_BOLD    "\x1b[1m"
#define C_RED     "\x1b[31m"
#define C_GREEN   "\x1b[32m"
#define C_YELLOW  "\x1b[33m"
#define C_BLUE    "\x1b[34m"
#define C_MAGENTA "\x1b[35m"
#define C_CYAN    "\x1b[36m"
#define C_BRED    "\x1b[91m"
#define C_BGREEN  "\x1b[92m"
#define C_BYELLOW "\x1b[93m"
#define C_BCYAN   "\x1b[96m"
#define C_BWHITE  "\x1b[97m"

/* ── Configuration ──────────────────────────────────────────── */
#define MAX_RULES         256
#define MAX_LOG_ENTRIES   10000
#define HASH_BUCKETS      4096
#define PORT_SCAN_THRESH  10     /* ports in 1 sec = port scan  */
#define DDOS_THRESH       100    /* packets in 1 sec = DDoS     */
#define LOG_FILE          "logs/firewall.log"
#define RULES_FILE        "logs/rules.dat"

/* ── Protocols ──────────────────────────────────────────────── */
enum Protocol { TCP = 6, UDP = 17, ICMP = 1, ANY = 0 };

/* ── Directions ─────────────────────────────────────────────── */
enum Direction { INBOUND = 0, OUTBOUND = 1, BOTH = 2 };

/* ── Actions ────────────────────────────────────────────────── */
enum Action { ALLOW = 0, BLOCK = 1 };

/* ── Packet verdict ─────────────────────────────────────────── */
enum Verdict {
    VERDICT_ALLOW,
    VERDICT_BLOCK_BLACKLIST,
    VERDICT_BLOCK_PREFIX,
    VERDICT_BLOCK_RULE,
    VERDICT_BLOCK_STATEFUL,
    VERDICT_BLOCK_INTRUSION,
    VERDICT_ALLOW_WHITELIST,
    VERDICT_ALLOW_RULE
};

/* ════════════════════════════════════════════════════════════
 *  PACKET — one network request being inspected
 * ════════════════════════════════════════════════════════════ */
struct Packet {
    int         id;
    string      src_ip;
    string      dst_ip;
    int         src_port;
    int         dst_port;
    Protocol    protocol;
    Direction   direction;
    int         size;          /* bytes */
    long        timestamp;
    string      payload;

    Packet() : id(0), src_port(0), dst_port(0),
               protocol(TCP), direction(INBOUND),
               size(0), timestamp(0) {}

    string protoStr() const {
        switch(protocol) {
            case TCP:  return "TCP";
            case UDP:  return "UDP";
            case ICMP: return "ICMP";
            default:   return "ANY";
        }
    }
};

/* ════════════════════════════════════════════════════════════
 *  FIREWALL RULE — one access control entry
 * ════════════════════════════════════════════════════════════ */
struct Rule {
    int       id;
    int       priority;        /* lower number = higher priority */
    string    src_ip;          /* "*" means any */
    string    dst_ip;
    int       src_port;        /* 0 = any */
    int       dst_port;
    Protocol  protocol;
    Direction direction;
    Action    action;
    string    description;

    /* AVL Tree needs comparison */
    bool operator<(const Rule& other) const {
        return priority < other.priority;
    }
};

/* ════════════════════════════════════════════════════════════
 *  LOG ENTRY — one event recorded
 * ════════════════════════════════════════════════════════════ */
struct LogEntry {
    long    timestamp;
    Packet  packet;
    Verdict verdict;
    string  reason;
    int     rule_id;           /* which rule matched, -1 if none */

    LogEntry* next;            /* linked list pointer */
};

/* ════════════════════════════════════════════════════════════
 *  CONNECTION STATE — for stateful inspection
 * ════════════════════════════════════════════════════════════ */
struct ConnState {
    string  src_ip;
    string  dst_ip;
    int     src_port;
    int     dst_port;
    Protocol protocol;
    long    established_time;
    long    last_seen;
    bool    active;
};

/* ════════════════════════════════════════════════════════════
 *  INTRUSION RECORD — track suspicious IPs
 * ════════════════════════════════════════════════════════════ */
struct IntrusionRecord {
    string       ip;
    int          packet_count;
    vector<int>  ports_tried;
    long         first_seen;
    long         last_seen;
    bool         flagged_portscan;
    bool         flagged_ddos;
};

/* ════════════════════════════════════════════════════════════
 *  STATS — performance counters
 * ════════════════════════════════════════════════════════════ */
struct FirewallStats {
    atomic<long> total_packets{0};
    atomic<long> allowed{0};
    atomic<long> blocked{0};
    atomic<long> blacklist_hits{0};
    atomic<long> whitelist_hits{0};
    atomic<long> rule_hits{0};
    atomic<long> intrusion_alerts{0};
    atomic<long> bytes_processed{0};
    long         start_time;
};
