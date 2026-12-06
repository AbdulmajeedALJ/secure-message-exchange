"""Secure message exchange (local demonstration prototype). Primitives are provided by cryptography.
Not a production protocol; see README limitations, notably replay/key lifecycle.
"""
from __future__ import annotations
import argparse
import base64
import getpass
import hashlib
import json
import os
from pathlib import Path
import sys
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac, padding, serialization
from cryptography.hazmat.primitives.asymmetric import dh, ed25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

LABEL = "ExampleCorp-SMX-DEMO-USER-v1"
# Public standardized parameter, RFC3526 section 3; not secret key material.
P = int('''FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
15728E5A 8AACAA68 FFFFFFFF FFFFFFFF'''.replace(' ', '').replace('\n', ''), 16)
PARAM_NUMBERS = dh.DHParameterNumbers(P, 2, (P - 1) // 2)
PARAMETERS = PARAM_NUMBERS.parameters()

class Rejected(ValueError):
    """Untrusted or inconsistent input; no plaintext should be released."""

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('ascii')

def b64(value):
    return base64.b64encode(value).decode('ascii')

def unb64(value, size=None):
    if not isinstance(value, str):
        raise Rejected('invalid base64 type')
    try:
        result = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise Rejected('invalid base64') from exc
    if size is not None and len(result) != size:
        raise Rejected('invalid field length')
    if b64(result) != value:
        raise Rejected('noncanonical base64')
    return result

def fields(value, names):
    if not isinstance(value, dict) or set(value) != set(names.split()):
        raise Rejected('unexpected/missing fields')

def sha(value):
    return hashlib.sha256(value).hexdigest()

def public_hex(private):
    return f'{private.public_key().public_numbers().y:0512x}'

def peer_key(value):
    if not isinstance(value, str) or len(value) != 512 or any(c not in '0123456789abcdef' for c in value):
        raise Rejected('invalid DH encoding')
    y = int(value, 16)
    # Public-parameter validation only; DH exponentiation/exchange is library-side.
    if not 2 <= y <= P - 2 or pow(y, (P - 1) // 2, P) != 1:
        raise Rejected('invalid DH public value')
    return dh.DHPublicNumbers(y, PARAM_NUMBERS).public_key()

def sign(key, context, value):
    return b64(key.sign(context + canonical(value)))

def verify(key, context, value, signature):
    try:
        key.verify(unb64(signature, 64), context + canonical(value))
    except InvalidSignature as exc:
        raise Rejected('signature verification failed') from exc

def make_offer(bob_identity, bob_dh=None):
    bob_dh = bob_dh or PARAMETERS.generate_private_key()
    body = {'label': LABEL, 'group': 'RFC3526-14', 'bob_dh': public_hex(bob_dh),
            'offer_id': os.urandom(16).hex()}
    return {'body': body, 'signature': sign(bob_identity, b'SMX-OFFER\0', body)}, bob_dh

def verify_offer(offer, bob_public):
    fields(offer, 'body signature')
    body = offer['body']; fields(body, 'label group bob_dh offer_id')
    if body['label'] != LABEL or body['group'] != 'RFC3526-14':
        raise Rejected('unsupported offer')
    if not isinstance(body['offer_id'], str) or len(body['offer_id']) != 32 or any(c not in '0123456789abcdef' for c in body['offer_id']):
        raise Rejected('invalid offer ID')
    verify(bob_public, b'SMX-OFFER\0', body, offer['signature'])
    return peer_key(body['bob_dh'])

def derive(shared, header):
    material = HKDF(algorithm=hashes.SHA256(), length=64,
                    salt=unb64(header['salt'], 32),
                    info=b'SMX-KEYS\0' + canonical(header)).derive(shared)
    return material[:32], material[32:]

def aes_encrypt(key, plaintext, mode, iv):
    if len(key) != 32 or len(iv) != 16 or mode not in ('CBC', 'CTR'):
        raise Rejected('invalid cipher parameters')
    source = plaintext
    if mode == 'CBC':
        pad = padding.PKCS7(128).padder()
        source = pad.update(plaintext) + pad.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv) if mode == 'CBC' else modes.CTR(iv))
    enc = cipher.encryptor()
    return enc.update(source) + enc.finalize()

def aes_decrypt(key, ciphertext, mode, iv):
    if len(key) != 32 or len(iv) != 16 or mode not in ('CBC', 'CTR'):
        raise Rejected('invalid cipher parameters')
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv) if mode == 'CBC' else modes.CTR(iv))
    dec = cipher.decryptor()
    raw = dec.update(ciphertext) + dec.finalize()
    if mode == 'CBC':
        unpad = padding.PKCS7(128).unpadder()
        raw = unpad.update(raw) + unpad.finalize()
    return raw

def mac(key, body):
    obj = hmac.HMAC(key, hashes.SHA256())
    obj.update(b'SMX-MAC\0' + canonical(body))
    return obj.finalize()

def check_mac(key, body, tag):
    obj = hmac.HMAC(key, hashes.SHA256())
    obj.update(b'SMX-MAC\0' + canonical(body))
    try:
        obj.verify(unb64(tag, 32))
    except InvalidSignature as exc:
        raise Rejected('HMAC verification failed') from exc

def protect(plaintext, mode, alice_identity, bob_public, offer):
    """Return a public envelope and non-secret diagnostic fingerprints."""
    if mode not in ('CBC', 'CTR'):
        raise Rejected('unsupported mode')
    bob_peer = verify_offer(offer, bob_public)
    alice_dh = PARAMETERS.generate_private_key()
    header = {'label': LABEL, 'mode': mode, 'offer': offer,
              'alice_dh': public_hex(alice_dh), 'iv': b64(os.urandom(16)),
              'salt': b64(os.urandom(32))}
    shared = alice_dh.exchange(bob_peer)
    aes_key, mac_key = derive(shared, header)
    body = {'header': header, 'ciphertext': b64(aes_encrypt(aes_key, plaintext, mode, unb64(header['iv'], 16)))}
    signed = {'body': body, 'tag': b64(mac(mac_key, body))}
    envelope = {**signed, 'signature': sign(alice_identity, b'SMX-ENVELOPE\0', signed)}
    return envelope, {'shared_sha256': sha(shared), 'derived_sha256': sha(aes_key + mac_key)}

def receive(envelope, bob_dh, alice_public, bob_public, expected_offer):
    fields(envelope, 'body tag signature')
    signed = {'body': envelope['body'], 'tag': envelope['tag']}
    verify(alice_public, b'SMX-ENVELOPE\0', signed, envelope['signature'])
    body = envelope['body']; fields(body, 'header ciphertext')
    header = body['header']; fields(header, 'label mode offer alice_dh iv salt')
    if header['label'] != LABEL or header['mode'] not in ('CBC', 'CTR'):
        raise Rejected('unsupported envelope')
    verify_offer(header['offer'], bob_public)
    if canonical(header['offer']) != canonical(expected_offer):
        raise Rejected('offer mismatch')
    if public_hex(bob_dh) != header['offer']['body']['bob_dh']:
        raise Rejected('wrong DH private key')
    iv = unb64(header['iv'], 16)
    shared = bob_dh.exchange(peer_key(header['alice_dh']))
    aes_key, mac_key = derive(shared, header)
    check_mac(mac_key, body, envelope['tag'])  # Never unpad/decrypt before verification.
    plaintext = aes_decrypt(aes_key, unb64(body['ciphertext']), header['mode'], iv)
    return plaintext, {'signature_verified': True, 'hmac_verified': True,
                       'shared_sha256': sha(shared), 'derived_sha256': sha(aes_key + mac_key)}

def no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise Rejected('duplicate JSON key')
        out[key] = value
    return out

def load_json(path):
    return json.loads(Path(path).read_text('utf-8'), object_pairs_hook=no_duplicates)

def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, sort_keys=True) + '\n', encoding='utf-8')

def save_private(path, key, password):
    if len(password) < 12:
        raise ValueError('Use a passphrase of at least 12 bytes')
    payload = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(password))
    # Exclusive create prevents accidental replacement of an existing private key.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(payload)

def load_private(path, password, expected_type):
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password)
    if not isinstance(key, expected_type):
        raise Rejected('wrong private-key type')
    return key

def load_public(path):
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, ed25519.Ed25519PublicKey):
        raise Rejected('wrong public-key type')
    return key

def initialize(directory, password):
    directory = Path(directory); directory.mkdir(parents=True, exist_ok=False, mode=0o700)
    for name in ('alice', 'bob'):
        identity = ed25519.Ed25519PrivateKey.generate()
        save_private(directory / f'{name}-identity.pem', identity, password)
        (directory / f'{name}-public.pem').write_bytes(identity.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

def password_prompt():
    # Environment option for isolated automation only, never a command-line argument.
    value = os.environ.get('SMX_KEY_PASSWORD')
    return (value if value is not None else getpass.getpass('Local key passphrase (>=12 bytes): ')).encode()

def cli_main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='command', required=True)
    init = subs.add_parser('init'); init.add_argument('--keys', required=True)
    offer = subs.add_parser('offer'); offer.add_argument('--keys', required=True)
    offer.add_argument('--out', required=True); offer.add_argument('--dh-key', required=True)
    send = subs.add_parser('send'); send.add_argument('--keys', required=True)
    send.add_argument('--offer', required=True); send.add_argument('--mode', choices=['CBC', 'CTR'], required=True)
    inputs = send.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--input'); inputs.add_argument('--message')
    send.add_argument('--out', required=True)
    recv = subs.add_parser('receive'); recv.add_argument('--keys', required=True)
    recv.add_argument('--offer', required=True); recv.add_argument('--dh-key', required=True)
    recv.add_argument('--input', required=True); recv.add_argument('--out', required=True)
    args = parser.parse_args()
    try:
        pwd = password_prompt(); keys = Path(args.keys)
        if args.command == 'init':
            initialize(keys, pwd)
            print(json.dumps({'status': 'initialized', 'label': LABEL})); return 0
        if args.command == 'offer':
            identity = load_private(keys / 'bob-identity.pem', pwd, ed25519.Ed25519PrivateKey)
            proposal, private = make_offer(identity)
            save_private(args.dh_key, private, pwd); write_json(args.out, proposal)
            print(json.dumps({'status': 'offer_created', 'bob_dh_public': public_hex(private)})); return 0
        if args.command == 'send':
            identity = load_private(keys / 'alice-identity.pem', pwd, ed25519.Ed25519PrivateKey)
            plaintext = Path(args.input).read_bytes() if args.input else args.message.encode('utf-8')
            envelope, _ = protect(plaintext, args.mode, identity, load_public(keys / 'bob-public.pem'), load_json(args.offer))
            write_json(args.out, envelope)
            print(json.dumps({'status': 'protected', 'mode': args.mode, 'plaintext_bytes': len(plaintext),
                              'ciphertext_bytes': len(unb64(envelope['body']['ciphertext']))})); return 0
        private = load_private(args.dh_key, pwd, dh.DHPrivateKey)
        plaintext, _ = receive(load_json(args.input), private, load_public(keys / 'alice-public.pem'),
                               load_public(keys / 'bob-public.pem'), load_json(args.offer))
        # No output file is opened until all checks have succeeded.
        with open(args.out, 'xb') as output:
            output.write(plaintext)
        print(json.dumps({'status': 'accepted', 'plaintext_bytes': len(plaintext)})); return 0
    except (ValueError, TypeError, KeyError, OSError, OverflowError) as exc:
        print(json.dumps({'status': 'rejected', 'reason': str(exc)}), file=sys.stderr)
        return 2


NONALIGNED = b'DEMO-USER|\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a'
SHORT_MESSAGE = b'DEMO-USER: ExampleCorp short message.\n'

# Controlled counter-reuse experiment
"""Controlled CTR-counter-reuse experiment, isolated public demo messages only."""
import json
import os


def xor(a, b):
    if len(a) != len(b):
        raise ValueError('XOR evidence requires equal lengths')
    return bytes(x ^ y for x, y in zip(a, b))

def experiment():
    key = os.urandom(32)  # Never exported.
    p1 = b'DEMO-USER: Pay Alice 1000 SAR now.'
    p2 = b'DEMO-USER: Pay Alice 9000 SAR now.'
    n1, n2, n3 = os.urandom(16), os.urandom(16), os.urandom(16)
    while n2 == n1:
        n2 = os.urandom(16)
    while n3 in (n1, n2):
        n3 = os.urandom(16)
    c1 = aes_encrypt(key, p1, 'CTR', n1)
    baseline = aes_encrypt(key, p2, 'CTR', n2)
    reused = aes_encrypt(key, p2, 'CTR', n1)  # Exactly one change: second initial counter.
    corrected = aes_encrypt(key, p2, 'CTR', n3)
    expected_xor = xor(p1, p2)
    evidence = {
        'label': 'SMX-DEMO-USER', 'baseline': 'same key, different counters',
        'controlled_change': 'replace only second-message counter n2 with n1',
        'prediction': 'C1 XOR C2 equals P1 XOR P2; known P1 recovers P2',
        'p1_ascii': p1.decode(), 'p2_ascii': p2.decode(),
        'counter1_hex': n1.hex(), 'counter2_baseline_hex': n2.hex(), 'counter2_corrected_hex': n3.hex(),
        'c1_hex': c1.hex(), 'c2_baseline_hex': baseline.hex(),
        'c2_reused_hex': reused.hex(), 'c2_corrected_hex': corrected.hex(),
        'plaintext_xor_hex': expected_xor.hex(), 'reused_ciphertext_xor_hex': xor(c1, reused).hex(),
        'baseline_xor_relation': xor(c1, baseline) == expected_xor,
        'misuse_xor_relation': xor(c1, reused) == expected_xor,
        'recovered_p2_ascii': xor(xor(c1, reused), p1).decode(),
        'corrected_xor_relation': xor(c1, corrected) == expected_xor,
        'baseline_known_plaintext_recovery': xor(xor(c1, baseline), p1) == p2,
        'corrected_known_plaintext_recovery': xor(xor(c1, corrected), p1) == p2,
        'scope': 'raw CTR only; no MAC removed between baseline and misuse; both lack integrity. No actual keys printed.'}
    return evidence


# Reproducible demonstration
"""Produce fresh, machine-readable evidence; no network or secret-key export."""
from datetime import datetime
import copy
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric import ed25519
s = sys.modules[__name__]


ROOT = Path(__file__).resolve().parent
OUT = ROOT / 'evidence'

def record(name, data):
    s.write_json(OUT / name, data)

def attempt(function):
    try:
        function()
        return 'accepted'
    except s.Rejected as exc:
        return 'rejected: ' + str(exc)

def demo_main():
    OUT.mkdir(exist_ok=True)
    alice, bob = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    offer, bob_dh = s.make_offer(bob)
    alice_dh = s.PARAMETERS.generate_private_key()
    shared_a = alice_dh.exchange(s.peer_key(s.public_hex(bob_dh)))
    shared_b = bob_dh.exchange(s.peer_key(s.public_hex(alice_dh)))
    context = {'label': s.LABEL, 'alice_dh': s.public_hex(alice_dh),
               'bob_dh': s.public_hex(bob_dh), 'salt': s.b64(os.urandom(32))}
    ka, kb = s.derive(shared_a, context), s.derive(shared_b, context)
    assert shared_a == shared_b and ka == kb and ka[0] != ka[1]
    record('E01-key-establishment.json', {
        'label': s.LABEL, 'dh_group': 'RFC3526-14', 'modulus_bits': s.P.bit_length(), 'generator': 2,
        'alice_public_hex': s.public_hex(alice_dh), 'bob_public_hex': s.public_hex(bob_dh),
        'alice_shared_sha256': s.sha(shared_a), 'bob_shared_sha256': s.sha(shared_b),
        'shared_results_match': shared_a == shared_b, 'derived_results_match': ka == kb,
        'alice_derived_sha256': s.sha(b''.join(ka)), 'bob_derived_sha256': s.sha(b''.join(kb)),
        'aes_key_bytes': len(ka[0]), 'hmac_key_bytes': len(ka[1]), 'subkeys_different': ka[0] != ka[1],
        'hkdf': 'SHA256 extract-and-expand; 64 output bytes; 32-byte public salt',
        'salt_base64': context['salt'], 'signing_algorithm': 'Ed25519', 'signature_bytes': 64,
        'alice_signing_public_hex': alice.public_key().public_bytes_raw().hex(),
        'bob_signing_public_hex': bob.public_key().public_bytes_raw().hex(),
        'secret_disclosure': 'Only fingerprints; no private values, shared secret or derived keys exported.'})
    fresh = b'DEMO-USER|' + os.urandom(43)
    (OUT/'fresh-random-input.bin').write_bytes(fresh)
    inputs = {'short_text': SHORT_MESSAGE,
              'nonaligned_file': NONALIGNED, 'fresh_random_file': fresh}
    rows = []
    for name, plaintext in inputs.items():
        for mode in ('CBC', 'CTR'):
            iv1, iv2 = os.urandom(16), os.urandom(16)
            c1 = s.aes_encrypt(ka[0], plaintext, mode, iv1)
            c2 = s.aes_encrypt(ka[0], plaintext, mode, iv2)
            assert s.aes_decrypt(ka[0], c1, mode, iv1) == s.aes_decrypt(ka[0], c2, mode, iv2) == plaintext
            assert c1 != c2
            env, sender = s.protect(plaintext, mode, alice, bob.public_key(), offer)
            restored, receiver = s.receive(env, bob_dh, alice.public_key(), bob.public_key(), offer)
            assert restored == plaintext and sender['derived_sha256'] == receiver['derived_sha256']
            s.write_json(OUT/f'{name}-{mode}-envelope.json', env)
            rows.append({'input': name, 'plaintext_bytes': len(plaintext), 'plaintext_sha256': s.sha(plaintext),
                'mode': mode, 'ciphertext_bytes': len(c1), 'padding_bytes': len(c1)-len(plaintext),
                'iv1_hex': iv1.hex(), 'iv2_hex': iv2.hex(), 'ciphertext1_hex': c1.hex(), 'ciphertext2_hex': c2.hex(),
                'same_aes_key_for_mode_comparison': True, 'repeated_ciphertexts_equal': c1 == c2,
                'roundtrip_equal': restored == plaintext,
                'integrated_sender_receiver_key_fingerprints_match': sender['derived_sha256'] == receiver['derived_sha256']})
    record('E02-mode-comparison.json', rows)
    env, _ = s.protect(inputs['nonaligned_file'], 'CBC', alice, bob.public_key(), offer)
    original = attempt(lambda: s.receive(env, bob_dh, alice.public_key(), bob.public_key(), offer))
    modified = copy.deepcopy(env)
    ct = bytearray(s.unb64(modified['body']['ciphertext'])); ct[0] ^= 1
    modified['body']['ciphertext'] = s.b64(ct)
    sig_result = attempt(lambda: s.receive(modified, bob_dh, alice.public_key(), bob.public_key(), offer))
    modified['signature'] = s.sign(alice, b'SMX-ENVELOPE\0', {k: modified[k] for k in ('body', 'tag')})
    mac_result = attempt(lambda: s.receive(modified, bob_dh, alice.public_key(), bob.public_key(), offer))
    assert original == 'accepted' and 'signature verification failed' in sig_result and 'HMAC verification failed' in mac_result
    record('E03-integrity.json', {'original_result': original, 'transmitted_hmac_base64': env['tag'], 'hmac_bytes': 32,
        'controlled_change': 'XOR first ciphertext byte with 1', 'modified_envelope_result': sig_result,
        'lab_resigned_modified_result': mac_result,
        'lab_resigning_explanation': 'Controlled Alice signs altered ciphertext but retains old MAC to isolate MAC validation. Not an attacker ability.',
        'verification_order': 'signature, offer binding, key agreement/KDF, HMAC, decryption/unpadding'})
    msg = {'text': inputs['short_text'].decode()}
    signature = s.sign(alice, b'MESSAGE-DEMO\0', msg)
    valid = attempt(lambda: s.verify(alice.public_key(), b'MESSAGE-DEMO\0', msg, signature))
    changed = {'text': msg['text'] + 'modified'}
    invalid = attempt(lambda: s.verify(alice.public_key(), b'MESSAGE-DEMO\0', changed, signature))
    assert valid == 'accepted' and invalid.startswith('rejected')
    record('E04-signatures.json', {'message': msg, 'modified_message': changed, 'signature_base64': signature,
        'signature_bytes': len(s.unb64(signature)), 'unchanged': valid, 'modified': invalid})
    misuse = experiment()
    assert misuse['misuse_xor_relation'] and not misuse['baseline_xor_relation'] and not misuse['corrected_xor_relation']
    assert misuse['recovered_p2_ascii'] == misuse['p2_ascii']
    record('E05-ctr-misuse.json', misuse)
    message, forged = b'DEMO-USER: approved=0', b'DEMO-USER: approved=1'
    tag, forged_tag = s.sha(message), s.sha(forged)
    hmac_tag = s.b64(s.mac(ka[1], {'message': s.b64(message)}))
    mac_result = attempt(lambda: s.check_mac(ka[1], {'message': s.b64(forged)}, hmac_tag))
    assert s.sha(forged) == forged_tag and mac_result.startswith('rejected')
    record('E07-hash-versus-mac.json', {'original_ascii': message.decode(), 'forged_ascii': forged.decode(),
        'original_sha256': tag, 'attacker_recomputed_sha256': forged_tag,
        'hash_only_receiver_accepts_replacement': s.sha(forged) == forged_tag,
        'unchanged_hmac_after_replacement': mac_result,
        'interpretation': 'No collision or SHA256 break; attacker replaces BOTH message and checksum.'})
    cli_records = []
    with tempfile.TemporaryDirectory(prefix='smx-demo-') as temporary:
        tmp = Path(temporary); (tmp/'nonaligned.bin').write_bytes(NONALIGNED); environment = {**os.environ, 'SMX_KEY_PASSWORD': os.urandom(32).hex()}
        commands = [
            ['init', '--keys', str(tmp/'keys')],
            ['offer', '--keys', str(tmp/'keys'), '--out', str(tmp/'offer.json'), '--dh-key', str(tmp/'bob-dh.pem')],
            ['send', '--keys', str(tmp/'keys'), '--offer', str(tmp/'offer.json'), '--mode', 'CBC', '--input', str(tmp/'nonaligned.bin'), '--out', str(tmp/'envelope.json')],
            ['receive', '--keys', str(tmp/'keys'), '--offer', str(tmp/'offer.json'), '--dh-key', str(tmp/'bob-dh.pem'), '--input', str(tmp/'envelope.json'), '--out', str(tmp/'received.bin')]]
        def run(cmd):
            proc = subprocess.run([sys.executable, str(ROOT/'secure_exchange.py'), *cmd], env=environment, capture_output=True, text=True)
            cli_records.append({'command': ('python3 secure_exchange.py ' + ' '.join(cmd)).replace(str(tmp), '<temporary-directory>').replace(str(ROOT), '.'),
                'exit_code': proc.returncode, 'stdout': proc.stdout.strip(), 'stderr': proc.stderr.strip()})
            return proc
        for cmd in commands:
            proc = run(cmd); assert proc.returncode == 0, proc.stderr
        assert (tmp/'received.bin').read_bytes() == inputs['nonaligned_file']
        bad = s.load_json(tmp/'envelope.json'); bad['body']['header']['iv'] = s.b64(os.urandom(16))
        s.write_json(tmp/'bad.json', bad)
        proc = run(['receive', '--keys', str(tmp/'keys'), '--offer', str(tmp/'offer.json'), '--dh-key', str(tmp/'bob-dh.pem'),
                    '--input', str(tmp/'bad.json'), '--out', str(tmp/'must-not-exist.bin')])
        assert proc.returncode == 2 and not (tmp/'must-not-exist.bin').exists()
        cli_records[-1]['output_file_exists'] = False
    record('E08-cli.json', {'commands': cli_records, 'roundtrip_equal': True,
        'private_files': 'Temporary encrypted keys cleaned up; none exported'})
    record('E09-environment.json', {'generated_at': datetime.now().astimezone().isoformat(), 'timezone': 'Asia/Riyadh',
        'python': platform.python_version(), 'cryptography': cryptography.__version__, 'crypto_backend': backend.openssl_version_text(),
        'platform': platform.platform(), 'fresh_input_bytes': len(fresh), 'fresh_input_sha256': s.sha(fresh),
        'fresh_input_source': 'os.urandom(43), prefixed with a fixed demo ID'})
    print('E01–E05 and E07–E09 generated; fresh input 53 bytes; all demonstration assertions passed.')


def main():
    global OUT
    if len(sys.argv)>1 and sys.argv[1]=='misuse':
        print(json.dumps(experiment(),indent=2)); return 0
    if len(sys.argv)>1 and sys.argv[1]=='demo':
        with tempfile.TemporaryDirectory(prefix='smx-evidence-') as directory:
            OUT=Path(directory)
            demo_main()
            for file in sorted(OUT.iterdir()):
                print('\n### '+file.name)
                print(file.read_text() if file.suffix in ('.json','.txt') else json.dumps({'encoding':'base64','data':b64(file.read_bytes())}))
        return 0
    return cli_main()
if __name__=='__main__':
    sys.exit(main())
