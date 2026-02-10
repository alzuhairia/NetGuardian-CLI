# NetGuardian-CLI

NetGuardian-CLI est une suite de diagnostic reseau moderne basee sur `Scapy`, `Asyncio`, `Typer` et `Rich`.

## Fonctionnalites Cles

- `quick-scan`: diagnostic DNS + ICMP + TCP en une commande.
- `port-scan`: scan de ports TCP asynchrone avec file de jobs et workers bornes.
- `local-discovery`: inventaire LAN via ARP broadcast avec detection auto du sous-reseau.
- `interface-monitor`: surveillance des debits en temps reel avec warm-up et filtrage des interfaces inactives.
- `trace-diagnostic`: traceroute IPv4/IPv6 avec enrichissement ASN, cache local et gestion du rate-limiting.
- `pcap-analyze`: analyse offline de fichiers `.pcap/.pcapng` pour la forensics reseau.

## Installation

```bash
pip install -e .
```

Setup rapide (nouveau serveur):

```bash
bash scripts/install.sh
```

Avec alias local (`ng`):

```bash
bash scripts/install.sh --alias-local
```

Avec alias Docker (`ng`):

```bash
bash scripts/install.sh --alias-docker
```

## Utilisation

Note: certaines commandes Scapy (ARP/ICMP/traceroute) peuvent necessiter des privileges root/administrateur.

```bash
# Diagnostic rapide d'une cible
netguardian quick-scan google.com

# Decouverte des appareils du LAN
sudo netguardian local-discovery

# Scan de ports cible
netguardian port-scan 192.168.1.1 --ports "22,80,443,8000-8500" --concurrency 500

# Monitoring trafic (20 echantillons)
netguardian interface-monitor --iterations 20 --interval 1

# Traceroute enrichi ASN + export JSON
sudo netguardian trace-diagnostic 8.8.8.8 --export reports/trace.json

# Analyse offline d'une capture reseau
netguardian pcap-analyze capture.pcap --top 3 --export reports/pcap.json
```

## Export des Rapports

Toutes les commandes supportent `--export <fichier.json>`.

```bash
netguardian quick-scan github.com --export reports/quickscan.json
```

## Troubleshooting

| Erreur | Cause probable | Solution |
|---|---|---|
| `Permission denied` | Acces raw socket requis par Scapy | Relancer en root/Admin |
| `ASN API rate limit` | Trop de requetes ip-api | Attendre le cooldown ou relancer plus tard |
| Timeouts massifs au port scan | Concurrence trop elevee / firewall | Reduire `--concurrency` et/ou augmenter `--timeout` |

## Roadmap

- Packet sniffer leger integre
- Module speed test
- Tableau de bord web pour visualiser l'historique des exports

## Prerequis

- Python 3.10+
- Droits admin/root pour certaines operations bas niveau

## Contribution

Le guide complet pour ajouter un nouveau diagnostic est disponible dans `CONTRIBUTING.md`.

## Demo Script

Un script de demonstration terminal est disponible dans `scripts/demo.sh`.
