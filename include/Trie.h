/*
 * ================================================================
 *  Trie.h — IP Prefix Matching using Trie
 *
 *  WHY TRIE?
 *  ─────────
 *  A Trie (prefix tree) stores strings character by character.
 *  For IP addresses like "192.168.1.x" we store digit by digit.
 *  This lets us block entire IP RANGES with one entry.
 *
 *  Example:
 *  Insert "192.168" → blocks ALL IPs starting with 192.168.*.*
 *  Insert "10.0.0.1" → blocks only that specific IP
 *
 *  WHY NOT HASHMAP FOR THIS?
 *  ─────────────────────────
 *  HashMap can only match exact IPs.
 *  Trie can match prefixes — block entire subnets.
 *  This is how real firewalls implement subnet blocking.
 *
 *  COMPLEXITY
 *  ──────────
 *  Insert : O(m) where m = length of IP string
 *  Search : O(m) — follow characters down the tree
 *  Space  : O(ALPHABET * m * n) for n entries
 * ================================================================
 */

#pragma once
#include "firewall.h"

/* Each node in the Trie */
struct TrieNode {
    TrieNode* children[128];  /* ASCII characters */
    bool      is_end;         /* marks end of a blocked prefix */
    string    label;          /* what was inserted here */

    TrieNode() : is_end(false) {
        fill(children, children + 128, nullptr);
    }
};

class Trie {
private:
    TrieNode* root;
    int       count;

public:
    Trie() : count(0) {
        root = new TrieNode();
    }

    /* ── Insert IP prefix  O(m) ──────────────────────────── */
    void insert(const string& prefix, const string& label = "") {
        TrieNode* curr = root;
        for (char c : prefix) {
            int idx = (unsigned char)c;
            if (!curr->children[idx])
                curr->children[idx] = new TrieNode();
            curr = curr->children[idx];
        }
        curr->is_end = true;
        curr->label  = label.empty() ? prefix : label;
        count++;
    }

    /* ── Check if IP matches any blocked prefix  O(m) ───── */
    bool matchesPrefix(const string& ip, string& matched) const {
        TrieNode* curr = root;
        for (char c : ip) {
            int idx = (unsigned char)c;
            if (!curr->children[idx]) return false;
            curr = curr->children[idx];
            if (curr->is_end) {
                matched = curr->label;
                return true;
            }
        }
        return curr->is_end;
    }

    bool matchesPrefix(const string& ip) const {
        string dummy;
        return matchesPrefix(ip, dummy);
    }

    /* ── Remove prefix  O(m) ─────────────────────────────── */
    bool remove(const string& prefix) {
        return removeHelper(root, prefix, 0);
    }

    /* ── Display all blocked prefixes ────────────────────── */
    void display() const {
        cout << C_BRED "  Blocked IP Prefixes (Trie):\n" C_RESET;
        cout << "  ────────────────────────────────\n";
        displayHelper(root, "");
        if (count == 0)
            cout << C_YELLOW "  (empty)\n" C_RESET;
    }

    int getCount() const { return count; }

    /* ── Destructor ───────────────────────────────────────── */
    ~Trie() { deleteTree(root); }

private:
    bool removeHelper(TrieNode* node, const string& prefix, int depth) {
        if (!node) return false;
        if (depth == (int)prefix.size()) {
            if (node->is_end) {
                node->is_end = false;
                count--;
                return true;
            }
            return false;
        }
        int idx = (unsigned char)prefix[depth];
        return removeHelper(node->children[idx], prefix, depth + 1);
    }

    void displayHelper(TrieNode* node, const string& current) const {
        if (!node) return;
        if (node->is_end)
            cout << "  " << C_BRED << current
                 << C_RESET << "\n";
        for (int i = 0; i < 128; i++) {
            if (node->children[i])
                displayHelper(node->children[i],
                              current + (char)i);
        }
    }

    void deleteTree(TrieNode* node) {
        if (!node) return;
        for (int i = 0; i < 128; i++)
            deleteTree(node->children[i]);
        delete node;
    }
};
