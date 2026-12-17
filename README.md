# 🔑 Legacy Address

Eine Legacy-Adresse ist die Bitcoin-Adresse, die mit `1` beginnt. Das Skript `legacy_address.py` rechnet sie aus Entropy, Seed Phrase, Master Seed und Public Key. Die Schlüssel aus einem Lauf sind nur zum Nachrechnen, nicht für echte Coins. Voraussetzung: Python 3.11 oder neuer.

```
pip install mnemonic pycryptodome ecdsa base58
python legacy_address.py
```

---

<h3><details><summary>&nbsp;<b>💡 Grundlegendes</b></summary><h6>

```
- Entropy: Zufallszahl aus einem so großen Zahlenraum, dass eine Kollision statistisch fast unmöglich ist.
- Hashfunktion: digitaler Fingerabdruck, einheitliches Format, nur in eine Richtung.
- Checksum: vervollständigt den Input und macht Tippfehler unwahrscheinlich.
- Salt: Zusatzwert am Geheimnis, damit gleiche Secrets unterschiedliche Hashes ergeben.
- BIP: Bitcoin Improvement Proposal. BIP39 ist die Wortliste der Seed Phrase, BIP32 die Ableitung der Schlüssel.
```

</h6></details></h3>
<h3><details><summary>&nbsp;<b>🌱 Seed Phrase</b></summary><h6>

```
- 128 Bit Entropy (16 Bytes) aus secrets.token_bytes
- SHA-256 darüber, die ersten 4 Bit sind die Checksum (128 / 32)
- 132 Bit in 12 Gruppen zu je 11 Bit
- Jede Gruppe ist ein Index 0–2047 in der englischen BIP39-Liste
- 12 Wörter aus 2048: ca. 340 Sextillionen gültige Kombinationen (2^128)
```

Die Phrase stellt die Wallet wieder her, auch offline. Darum heißt sie auch Backup Seed oder Recovery Phrase.

</h6></details></h3>
<h3><details><summary>&nbsp;<b>🧂 Master Seed</b></summary><h6>

```
- PBKDF2, 2048 Runden HMAC-SHA512, 64 Bytes
- Salt beginnt mit "mnemonic", das Passwort darf leer sein
- Ab der zweiten Runde ist der vorige Hash der Salt
- Der Master Seed ist noch nicht der Private Key
```

</h6></details></h3>
<h3><details><summary>&nbsp;<b>🔐 Private Key und Chain Code</b></summary><h6>

```
- HMAC-SHA512 über den Master Seed, Salt ist "Bitcoin seed"
- Links 32 Bytes: Master Private Key
- Rechts 32 Bytes: Master Chain Code
- Ohne Chain Code keine Children Keys
- Vom Master Private Key führt kein Weg zurück zur Seed Phrase
```

Der Master Private Key kann Transaktionen signieren. Wer Children Keys nutzt, setzt das Hauptgeheimnis seltener ein.

</h6></details></h3>
<h3><details><summary>&nbsp;<b>🔓 Public Key</b></summary><h6>

```
- secp256k1: Public Key = Generatorpunkt mal Private Key
- Komprimiert: Präfix 02 bei geradem y, 03 bei ungeradem y, danach die x-Koordinate
- Dieselbe Nonce in zwei Signaturen macht den Private Key berechenbar
```

</h6></details></h3>
<h3><details><summary>&nbsp;<b>🏷️ Legacy-Adresse</b></summary><h6>

```
- SHA-256 über den Public Key, dann RIPEMD-160: Public Key Hash, 20 Bytes
- Version 0x00 davor: Mainnet, Legacy
- Double-SHA-256, die ersten 4 Bytes sind die Checksum
- 25 Bytes, Base58: die Adresse beginnt mit 1
```

Beispiel einer Legacy-Adresse: `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`

</h6></details></h3>
<h3><details><summary>&nbsp;<b>⚠️ Nur zum Nachrechnen</b></summary><h6>

```
- Keine Ausgabe dieses Skripts für echte Coins verwenden.
- Eine Adresse, die noch nie gesendet hat, zeigt den Public Key nicht on-chain.
- Shor zielt auf den Public Key. Für eine ungenutzte Adresse müsste er erst SHA-256 und RIPEMD-160 brechen.
- Grover: geeigneter für Quantum Attacks auf Hashes, aber immer noch ineffizient (halbiert nur Ergebnisraum).
```

</h6></details></h3>
