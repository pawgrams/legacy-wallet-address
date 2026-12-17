############################################################################
# LEGACY WALLET ADDRESS ERZEUGEN (im Detail)
############################################################################
# Keine Schlüssel aus diesem Beispiel für echte Coins nutzen.
# Nur für Testzwecke.
############################################################################
from secrets import token_bytes                                             # built-in
from hashlib import sha256                                                  # built-in
from mnemonic import Mnemonic                                               # pip install mnemonic
from Crypto.Protocol.KDF import PBKDF2                                      # pip install pycryptodome
from Crypto.Hash import SHA256, SHA512, RIPEMD160, HMAC                     # pip install pycryptodome
from ecdsa import SigningKey, SECP256k1                                     # pip install ecdsa
from base58 import b58encode                                                # pip install base58
############################################################################

def section(t): print("="*120, f"\033[32m{t}\033[0m", "="*120, sep="\n")    # print helper func für section titles

#---------------------------------------------------------------------------
# MNEMONIC PHRASE
#---------------------------------------------------------------------------
# https://github.com/trezor/python-mnemonic
# https://github.com/python/cpython/blob/main/Lib/hashlib.py
# https://pycryptodome.readthedocs.io/en/v3.23.0/src/hash/sha3_256.html
#---------------------------------------------------------------------------

def mnemo(bts=128):                                                         # bts: 128bit=12words; 256bit=24words

    ent = token_bytes(bts // 8)                                             # echte zufallszahl (secrets): 128 bit (16 bytes)
    chk = sha256(ent).digest()[0] >> 4                                      # checksum: erste 4 bit des SHA-256
    cmb = (int.from_bytes(ent) << 4) | chk                                  # kombiniert (concat): entropy + checksum
    lng = (bts + 4) // 11                                                   # anzahl indizies (anzahl gesamtbits // 11bit chunks)

    idx = []                                                                # init: leere index liste zum befüllen: list[int]
    for _ in range(lng):                                                    # loop: über anzahl words in ziel seedphrase
        iso = cmb & 2047                                                    # 2047=11111111111 (isoliert cmb kleinste 11bit: vergleicht mit AND)
        idx.insert(0, iso)                                                  # extrahierten 11 bit index an listanfang fügen
        #print(f"{iso:011b} -> {cmb:b}")                                    # jeweils rechte 11 bits exakt printen
        cmb >>= 11                                                          # bits des extrahierten index aus cmb entfernen
    
    wrd = Mnemonic("english").wordlist                                      # bip39 wordlist: list[str]                          
    mne = " ".join([wrd[i] for i in idx])                                   # words strings via index holen: dann string merge 
    print(f'{ent  =}\n{chk  =}\n{idx  =}\n{mne  =}')                        # konsolenausgabe
    return mne                                                              # return: seed phrase (str)

#---------------------------------------------------------------------------
# MASTER SEED, PRIVATE KEY UND CHAIN CODE
#---------------------------------------------------------------------------
# https://pycryptodome.readthedocs.io/en/v3.23.0/src/protocol/kdf.html
# https://pycryptodome.readthedocs.io/en/v3.23.0/src/hash/hmac.html
# https://pycryptodome.readthedocs.io/en/v3.23.0/src/hash/sha3_512.html
# https://pycryptodome.readthedocs.io/en/v3.23.0/src/util/util.html
#---------------------------------------------------------------------------

def master(mne, salt="mnemonic", pwd=""):                                   # mne:seedphrase; salt:vorgabe; pwd:walletkompatibel
    seed = PBKDF2(mne, salt+pwd, 64, 2048, None, SHA512)                    # master seed: PBKDF2(2048x HMAC-SHA512) 64bytes: 1 thread
    ms64 = HMAC.new(b"Bitcoin seed", seed, SHA512).digest()                 # 1x HMAC-SHA512: "Bitcoin seed" sonst ungültig
    priv, code = ms64[:32], ms64[32:]                                       # split: privkey(left 32bytes); chaincode(right 32bytes)
    print(f'{seed  =}\n{priv  =}\n{code  =}')                               # konsolenausgabe
    return priv, code                                                       # return (master): privatekey, chain code

#---------------------------------------------------------------------------
# PUBLIC KEY
#---------------------------------------------------------------------------
# https://pycryptodome.readthedocs.io/en/v3.23.0/src/signature/eddsa.html
# https://github.com/tlsfuzzer/python-ecdsa
#---------------------------------------------------------------------------

def pubkey(pri):                                                            # pubkey aus privkey berechnen
    vk = SigningKey.from_string(pri, SECP256k1).verifying_key               # privatekey obj instanz (aus bytestring) für secp256k1
    pp = vk.pubkey.point                                                    # pubkey: obj instanz: G(start) * privkey(skalar) = pubkey point x (uncompressed)
    px = bytes(pp.x().to_bytes(32, 'big'))                                  # x (compressed): y nur bei signatur via: y² = x³ + 7
    cv = b'\x02' if pp.y() % 2 == 0 else b'\x03'                            # prefix (faltung): 02=gerade, 03=ungerade (sparsam onchain)
    pk = cv + px                                                            # publickey (bytes concat): prefix + x-koordinate
    print(f'{vk  =}\n{pp  =}\n{px  =}\n{pk  =}')                            # konsolenausgabe
    return pk                                                               # return: pubkey

#---------------------------------------------------------------------------
# LEGACY WALLET ADDRESSE
#---------------------------------------------------------------------------
# https://pycryptodome.readthedocs.io/en/v3.23.0/src/hash/ripemd160.html
# https://github.com/keis/base58
#---------------------------------------------------------------------------

def address(pbk):                                                           # address erzeugen aus pubkey

    sha = SHA256.new(pbk).digest()                                          # sha256 hash von publickey
    pkh = RIPEMD160.new()                                                   # ripemd160 obj instanz (für pubkey hash)
    pkh.update(sha)                                                         # mehr schutz gg shor-algo (wg. quantencomputing)
    pkh = pkh.digest()                                                      # publickey hash (bytes)

    pkv = b'\x00' + pkh                                                     # bytes concat: version(0x00:mainnet) + publickey
    chk = sha256(sha256(pkv).digest()).digest()[:4]                         # checksum hash (double sha256): davon erste 4 bytes
    
    abin = pkv + chk                                                        # address (binary) = version + pubkeyhash + checksum
    ab58 = b58encode(abin).decode()                                         # address im base58 format (string)
   
    print(f'{pkh  =}\n{chk  =}\n{"-"*120}\n{abin  =}\n{ab58  =}')           # konsolenausgabe
    return ab58                                                             # return: legacy address (base58 string)

#---------------------------------------------------------------------------

def run():                                                                  # hauptfunktion
    section("MNEMO");   mne  = mnemo()                                      # seed phrase erzeugen
    section("MASTER");  priv = master(mne)[0]                               # master berechnen: (seed), privatekey, (chaincode)
    section("PUBKEY");  pubk = pubkey(priv)                                 # publickey berechnen
    section("ADDRESS"); addr = address(pubk)                                # adresse berechnen
    section("FERTIG")                                                       # konsolen statusinfo
    return addr                                                             # return: fertige base58 address 

#---------------------------------------------------------------------------

if __name__ == "__main__":                                                  # execution guard
    run()                                                                   # hauptfunktion ausführen

############################################################################
# HINWEISE: zu Quantum Attacks
############################################################################

# Shor-Algorithmus:
    # Berechnet Privatekey direkt aus Publickey (knackt ECDSA)
    # Seed Phrase stärke & PBKDF2 Obfuscation daher irrelevant für Shor
    # Schutz:
        # Adressen die noch nie TX gesendet haben sind sicherer gegen Shor
        # da Public Key nicht öffentlich ist
        # Shor Müsste erst RIPEMD160 & SHA256 knacken (ineffizient)
        # Darum gelten "Unused Addresses" als deutlich sicherer
        
#---------------------------------------------------------------------------

# Grover-Algorithmus:
    # Geeigneter für Quantum Attacks auf Hashes
    # Aber immernoch ineffizient (halbiert nur Ergebnisraum)

#---------------------------------------------------------------------------

# Heutige Quantencomputer:
    # Kohärenzzeit ("Quantum Runtime"): max. 100 bis 300 Mikrosekunden
    # Studie aus 2022 schätzte, man bräuchte ca:
        # 317 Mio physische Qubits, um secp256k1 in einer 1h zu knacken
        # 1.9 Mrd physische Qubits, um secp256k1 in 10min zu knacken
    # Google's "Willow" QC hat ca. 100 ph. Qubits:
        # aber hardwarebasierte Quantum Error Correction (QEC)
        # welche besser wird, je mehr Qubits vorhanden sind
        # Studien aus 2026 schätzten: QEC mit 500K ph. Qubits KÖNNTEN genügen

#---------------------------------------------------------------------------

# Sorge der Krypto-Communities:
    # "Post-Quantum-Proof" ist derzeit Hot Topic in Dev-Communities
    # QC Akteure (z.B. Staaten) die heute Keys knacken (silent):
        # aber Coins erst später bewegen und abverkaufen
    # Oder QC Akteure, die heute massiv Daten sammeln:
        # um sofort zu agieren sobald Quantencomputer reif sind
    # Wenn Staat A es tut, muss Staat B es auch tun, um Schaden abzuwenden?
    # Wäre Satoshi's Wallet davon betroffen, wäre es historischer Einschnitt

############################################################################





