# 🔍 net-scanner

Scanner de réseau et de ports écrit en Python — projet éducatif réalisé dans le cadre du Bac Pro CIEL.

## Fonctionnalités

- Scan d'un hôte unique ou d'un réseau complet (CIDR)
- Détection des ports ouverts avec identification du service
- Récupération de bannière (banner grabbing)
- Scan multi-threadé pour de meilleures performances
- Détection si un hôte est actif avant de le scanner

## Installation

```bash
git clone https://github.com/thedevnoxa/net-scanner
cd net-scanner
pip install -r requirements.txt
```

## Utilisation

```bash
# Scanner un hôte sur les ports 1 à 1024
python3 scanner.py -t 192.168.1.1 -p 1-1024

# Scanner un réseau entier
python3 scanner.py -t 192.168.1.0/24 -p 22,80,443,3306

# Ajuster le nombre de threads
python3 scanner.py -t 10.0.0.1 -p 1-65535 --threads 200
```

## Exemple de sortie

```
[*] Starting scan at 2026-04-19 14:32:00
[+] Host UP: 192.168.1.1
============================================================
SCAN RESULTS
============================================================

Host: 192.168.1.1
PORT     SERVICE         BANNER
-------------------------------------------------------
22       SSH             SSH-2.0-OpenSSH_8.9
80       HTTP            HTTP/1.1 200 OK
443      HTTPS-Alt
```

## ⚠️ Avertissement légal

Cet outil est destiné à un usage **éducatif uniquement**.  
Ne scannez que des réseaux et machines dont vous avez l'autorisation explicite.  
L'utilisation non autorisée est illégale.

## Stack

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)

---
*Projet réalisé par [Noxa](https://github.com/thedevnoxa) — Bac Pro CIEL*
