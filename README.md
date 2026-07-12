# Enterprise Firewall Simulation

Multi-layer packet filtering engine in C++ mimicking Cisco ASA architecture.

## Data Structures Used
| Structure    | Purpose                        | Complexity  |
|-------------|-------------------------------|-------------|
| HashMap      | IP blacklist/whitelist lookup  | O(1)        |
| Trie         | IP prefix/subnet blocking      | O(m)        |
| AVL Tree     | Priority-ordered ACL rules     | O(log n)    |
| Queue        | Packet buffer (FIFO)           | O(1)        |
| Linked List  | Traffic log                    | O(1) insert |

## How to Compile
```bash
g++ -Wall -O2 -std=c++17 -Iinclude src/main.cpp -o firewall
```

## How to Run
```bash
./firewall      # Linux/Mac
firewall.exe    # Windows
```

## Features
- 6 layer packet filtering pipeline
- HashMap O(1) IP blacklist and whitelist
- Trie subnet prefix blocking
- AVL Tree priority ordered ACL rules
- Stateful packet inspection
- Intrusion detection (port scan + DDoS)
- Auto blacklisting of attackers
- 10000+ packets/sec throughput benchmark
- ANSI color coded terminal UI