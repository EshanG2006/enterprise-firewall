/*
 * ================================================================
 *  AVLTree.h — AVL Tree for Priority-Ordered Firewall Rules
 *
 *  WHY AVL TREE FOR RULES?
 *  ───────────────────────
 *  Firewall rules have PRIORITY. Lower number = checked first.
 *  We need:
 *    Insert rule in priority order : O(log n)
 *    Find highest priority match   : O(log n)
 *    Delete rule by ID             : O(log n)
 *    In-order traversal            : O(n) sorted by priority
 *
 *  A sorted array would give O(n) insert.
 *  A linked list gives O(n) search.
 *  AVL Tree gives O(log n) for all operations.
 *
 *  KEY = rule priority (lower priority number = higher importance)
 * ================================================================
 */

#pragma once
#include "firewall.h"

struct AVLNode {
    Rule     data;
    int      height;
    AVLNode* left;
    AVLNode* right;

    AVLNode(Rule r) : data(r), height(0),
                      left(nullptr), right(nullptr) {}
};

class AVLTree {
private:
    AVLNode* root;
    int      count;

    int height(AVLNode* n) const { return n ? n->height : -1; }

    void updateHeight(AVLNode* n) {
        if (!n) return;
        n->height = 1 + max(height(n->left), height(n->right));
    }

    int balanceFactor(AVLNode* n) const {
        return n ? height(n->left) - height(n->right) : 0;
    }

    AVLNode* rotateRight(AVLNode* y) {
        AVLNode* x  = y->left;
        AVLNode* T2 = x->right;
        x->right = y; y->left = T2;
        updateHeight(y); updateHeight(x);
        return x;
    }

    AVLNode* rotateLeft(AVLNode* x) {
        AVLNode* y  = x->right;
        AVLNode* T2 = y->left;
        y->left = x; x->right = T2;
        updateHeight(x); updateHeight(y);
        return y;
    }

    AVLNode* rebalance(AVLNode* n) {
        updateHeight(n);
        int bf = balanceFactor(n);
        if (bf >  1 && balanceFactor(n->left)  >= 0) return rotateRight(n);
        if (bf >  1 && balanceFactor(n->left)  <  0) {
            n->left = rotateLeft(n->left); return rotateRight(n);
        }
        if (bf < -1 && balanceFactor(n->right) <= 0) return rotateLeft(n);
        if (bf < -1 && balanceFactor(n->right) >  0) {
            n->right = rotateRight(n->right); return rotateLeft(n);
        }
        return n;
    }

    AVLNode* insert(AVLNode* node, Rule r) {
        if (!node) { count++; return new AVLNode(r); }
        if (r.priority < node->data.priority)
            node->left  = insert(node->left,  r);
        else if (r.priority > node->data.priority)
            node->right = insert(node->right, r);
        else
            node->data = r;  /* same priority: update */
        return rebalance(node);
    }

    AVLNode* minNode(AVLNode* n) {
        while (n && n->left) n = n->left;
        return n;
    }

    AVLNode* deleteNode(AVLNode* node, int priority) {
        if (!node) return nullptr;
        if (priority < node->data.priority)
            node->left  = deleteNode(node->left,  priority);
        else if (priority > node->data.priority)
            node->right = deleteNode(node->right, priority);
        else {
            if (!node->left || !node->right) {
                AVLNode* child = node->left ?
                                 node->left : node->right;
                delete node; count--;
                return child;
            }
            AVLNode* succ = minNode(node->right);
            node->data    = succ->data;
            node->right   = deleteNode(node->right,
                                       succ->data.priority);
        }
        return rebalance(node);
    }

    /* Match packet against rules in priority order */
    bool matchHelper(AVLNode* node, const Packet& pkt,
                     Rule& matched) const {
        if (!node) return false;

        /* Check left (higher priority = lower number) first */
        if (matchHelper(node->left, pkt, matched)) return true;

        /* Check this node */
        const Rule& r = node->data;
        bool src_match = (r.src_ip == "*" || r.src_ip == pkt.src_ip);
        bool dst_match = (r.dst_ip == "*" || r.dst_ip == pkt.dst_ip);
        bool sp_match  = (r.src_port == 0 || r.src_port == pkt.src_port);
        bool dp_match  = (r.dst_port == 0 || r.dst_port == pkt.dst_port);
        bool pr_match  = (r.protocol == ANY || r.protocol == pkt.protocol);
        bool dir_match = (r.direction == BOTH ||
                          r.direction == pkt.direction);

        if (src_match && dst_match && sp_match &&
            dp_match  && pr_match  && dir_match) {
            matched = r;
            return true;
        }

        /* Check right */
        return matchHelper(node->right, pkt, matched);
    }

    void inorderHelper(AVLNode* node,
                       vector<Rule>& rules) const {
        if (!node) return;
        inorderHelper(node->left, rules);
        rules.push_back(node->data);
        inorderHelper(node->right, rules);
    }

    void freeTree(AVLNode* node) {
        if (!node) return;
        freeTree(node->left);
        freeTree(node->right);
        delete node;
    }

public:
    AVLTree() : root(nullptr), count(0) {}
    ~AVLTree() { freeTree(root); }

    void insertRule(Rule r)       { root = insert(root, r); }
    void deleteRule(int priority) { root = deleteNode(root, priority); }
    int  getCount() const         { return count; }

    bool matchPacket(const Packet& pkt, Rule& matched) const {
        return matchHelper(root, pkt, matched);
    }

    vector<Rule> getAllRules() const {
        vector<Rule> rules;
        inorderHelper(root, rules);
        return rules;
    }

    int getHeight() const { return height(root); }
};
