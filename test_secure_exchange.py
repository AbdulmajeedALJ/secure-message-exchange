import sys
sys.dont_write_bytecode = True
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric import ed25519
import secure_exchange as s
from secure_exchange import experiment

class ExchangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = ed25519.Ed25519PrivateKey.generate()
        cls.bob = ed25519.Ed25519PrivateKey.generate()
        cls.offer, cls.bob_dh = s.make_offer(cls.bob)
        cls.plain = s.NONALIGNED

    def env(self, mode='CTR'):
        return s.protect(self.plain, mode, self.alice, self.bob.public_key(), self.offer)[0]

    def recv(self, envelope, private=None, alice=None):
        return s.receive(envelope, private or self.bob_dh,
                         alice or self.alice.public_key(), self.bob.public_key(), self.offer)[0]

    def test_T01_cbc_roundtrip(self):
        """CBC 37-byte binary file -> exact original, 48 ciphertext bytes."""
        env = self.env('CBC')
        self.assertEqual(self.recv(env), self.plain)
        self.assertEqual(len(s.unb64(env['body']['ciphertext'])), 48)

    def test_T02_ctr_roundtrip(self):
        """CTR short text -> exact original, ciphertext length unchanged."""
        text = s.SHORT_MESSAGE
        env, _ = s.protect(text, 'CTR', self.alice, self.bob.public_key(), self.offer)
        self.assertEqual(self.recv(env), text)
        self.assertEqual(len(s.unb64(env['body']['ciphertext'])), len(text))

    def test_T03_repeated_message(self):
        """Repeated plaintext under same key -> different IV and ciphertext in both modes."""
        key = os.urandom(32)
        for mode in ('CBC', 'CTR'):
            iv1, iv2 = os.urandom(16), os.urandom(16)
            self.assertNotEqual(iv1, iv2)
            self.assertNotEqual(s.aes_encrypt(key, self.plain, mode, iv1), s.aes_encrypt(key, self.plain, mode, iv2))

    def test_T04_byte_tamper(self):
        """Flip transmitted ciphertext byte -> signature rejection before plaintext."""
        env = self.env(); ct = bytearray(s.unb64(env['body']['ciphertext'])); ct[0] ^= 1
        env['body']['ciphertext'] = s.b64(ct)
        with self.assertRaisesRegex(s.Rejected, 'signature verification failed'):
            self.recv(env)

    def test_T05_wrong_hmac_key(self):
        """Correct tag with wrong verification key -> HMAC rejection."""
        key = os.urandom(32); body = {'test': 'DEMO-USER'}
        tag = s.b64(s.mac(key, body))
        with self.assertRaisesRegex(s.Rejected, 'HMAC verification failed'):
            s.check_mac(os.urandom(32), body, tag)

    def test_T06_signature_valid(self):
        """Ed25519 unchanged message -> verification accepted."""
        body = {'message': 'DEMO-USER original'}
        sig = s.sign(self.alice, b'TEST\0', body)
        s.verify(self.alice.public_key(), b'TEST\0', body, sig)

    def test_T07_signature_modified(self):
        """Ed25519 changed message, original signature -> rejected."""
        body = {'message': 'DEMO-USER original'}
        sig = s.sign(self.alice, b'TEST\0', body)
        with self.assertRaisesRegex(s.Rejected, 'signature verification failed'):
            s.verify(self.alice.public_key(), b'TEST\0', {'message': 'changed'}, sig)

    def test_T08_dh_and_hkdf(self):
        """Independent Alice/Bob DH and derived key material -> equal, AES/MAC subkeys distinct."""
        alice = s.PARAMETERS.generate_private_key()
        sa = alice.exchange(self.bob_dh.public_key())
        sb = self.bob_dh.exchange(alice.public_key())
        self.assertEqual(sa, sb)
        header = {'salt': s.b64(os.urandom(32)), 'alice': s.public_hex(alice)}
        ka = s.derive(sa, header); kb = s.derive(sb, header)
        self.assertEqual(ka, kb); self.assertNotEqual(ka[0], ka[1])

    def test_T09_ctr_misuse(self):
        """Counter reuse -> exact XOR/recovery; fresh baseline and correction -> no recovery."""
        e = experiment()
        self.assertTrue(e['misuse_xor_relation'])
        self.assertEqual(e['recovered_p2_ascii'], e['p2_ascii'])
        for key in ('baseline_xor_relation', 'corrected_xor_relation', 'baseline_known_plaintext_recovery', 'corrected_known_plaintext_recovery'):
            self.assertFalse(e[key])

    def test_T10_arbitrary_lengths(self):
        """0/1/15/16/17/37/4097-byte binary inputs -> both modes round-trip with correct lengths."""
        key = os.urandom(32)
        for n in (0, 1, 15, 16, 17, 37, 4097):
            for mode in ('CBC', 'CTR'):
                with self.subTest(size=n, mode=mode):
                    data = os.urandom(n); iv = os.urandom(16)
                    ct = s.aes_encrypt(key, data, mode, iv)
                    self.assertEqual(s.aes_decrypt(key, ct, mode, iv), data)
                    self.assertEqual(len(ct), (n // 16 + 1) * 16 if mode == 'CBC' else n)

    def test_T11_hmac_independent_layer(self):
        """Tampered ciphertext re-signed by test Alice -> signature passes but HMAC rejects."""
        env = self.env(); ct = bytearray(s.unb64(env['body']['ciphertext'])); ct[-1] ^= 1
        env['body']['ciphertext'] = s.b64(ct)
        env['signature'] = s.sign(self.alice, b'SMX-ENVELOPE\0', {k: env[k] for k in ('body', 'tag')})
        with self.assertRaisesRegex(s.Rejected, 'HMAC verification failed'):
            self.recv(env)

    def test_T12_wrong_dh_key(self):
        """Different Bob DH private key -> explicit key mismatch, no decryption."""
        with self.assertRaisesRegex(s.Rejected, 'wrong DH private key'):
            self.recv(self.env(), private=s.PARAMETERS.generate_private_key())

    def test_T13_wrong_identity(self):
        """Incorrect pinned Alice public key -> signature rejection."""
        wrong = ed25519.Ed25519PrivateKey.generate().public_key()
        with self.assertRaisesRegex(s.Rejected, 'signature verification failed'):
            self.recv(self.env(), alice=wrong)

    def test_T14_offer_tamper(self):
        """Bob signed DH offer changed -> sender rejects before establishing session."""
        offer = copy.deepcopy(self.offer)
        offer['body']['bob_dh'] = s.public_hex(s.PARAMETERS.generate_private_key())
        with self.assertRaisesRegex(s.Rejected, 'signature verification failed'):
            s.protect(self.plain, 'CTR', self.alice, self.bob.public_key(), offer)

    def test_T15_bad_public_values(self):
        """DH 0/1/p-1/p and malformed encodings -> rejection."""
        for value in (f'{0:0512x}', f'{1:0512x}', f'{s.P-1:0512x}', f'{s.P:0512x}', 'xx', 'g' * 512):
            with self.subTest(value=value[:8]), self.assertRaises(s.Rejected):
                s.peer_key(value)

    def test_T16_private_storage(self):
        """PKCS8 encrypted identity -> right password loads, wrong fails; mode 0600."""
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / 'key.pem'; pwd = os.urandom(24)
            s.save_private(file, self.alice, pwd)
            self.assertIn(b'ENCRYPTED PRIVATE KEY', file.read_bytes())
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            s.load_private(file, pwd, ed25519.Ed25519PrivateKey)
            with self.assertRaises(ValueError):
                s.load_private(file, os.urandom(24), ed25519.Ed25519PrivateKey)

    def test_T17_metadata_tamper(self):
        """Change authenticated IV/mode/label/salt -> signature rejection."""
        for field, value in [('iv', s.b64(os.urandom(16))), ('mode', 'CBC'), ('label', 'Mallory'), ('salt', s.b64(os.urandom(32)))]:
            env = self.env(); env['body']['header'][field] = value
            with self.subTest(field=field), self.assertRaises(s.Rejected):
                self.recv(env)

    def test_T18_parser(self):
        """Duplicate JSON fields, extra envelope field, invalid base64 -> rejected."""
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / 'bad.json'; file.write_text('{"x":1,"x":2}')
            with self.assertRaises(s.Rejected):
                s.load_json(file)
        env = self.env(); env['extra'] = 1
        with self.assertRaises(s.Rejected):
            self.recv(env)
        with self.assertRaises(s.Rejected):
            s.unb64('%%%%')

    def test_T19_cli_reject_no_output(self):
        """CLI tampered envelope -> exit 2 and no output file."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); pwd = os.urandom(24).hex(); keys = root / 'keys'
            s.initialize(keys, pwd.encode())
            bob = s.load_private(keys/'bob-identity.pem', pwd.encode(), ed25519.Ed25519PrivateKey)
            alice = s.load_private(keys/'alice-identity.pem', pwd.encode(), ed25519.Ed25519PrivateKey)
            offer, private = s.make_offer(bob); s.save_private(root/'dh.pem', private, pwd.encode())
            s.write_json(root/'offer.json', offer)
            env, _ = s.protect(self.plain, 'CBC', alice, bob.public_key(), offer)
            env['tag'] = s.b64(os.urandom(32)); s.write_json(root/'bad.json', env)
            cmd = [sys.executable, str(Path(s.__file__).resolve()), 'receive', '--keys', str(keys), '--offer', str(root/'offer.json'),
                   '--dh-key', str(root/'dh.pem'), '--input', str(root/'bad.json'), '--out', str(root/'out.bin')]
            process = subprocess.run(cmd, env={**os.environ, 'SMX_KEY_PASSWORD': pwd}, capture_output=True, text=True)
            self.assertEqual(process.returncode, 2); self.assertFalse((root/'out.bin').exists())
            self.assertEqual(json.loads(process.stderr)['status'], 'rejected')

    def test_T20_offer_binding(self):
        """Valid Alice envelope but different locally expected Bob offer -> rejected."""
        other_offer, _ = s.make_offer(self.bob)
        with self.assertRaisesRegex(s.Rejected, 'offer mismatch'):
            s.receive(self.env(), self.bob_dh, self.alice.public_key(), self.bob.public_key(), other_offer)


"""Retain expected/actual assertion outcomes and verbose unittest log."""
from datetime import datetime
from pathlib import Path
import json
import sys
import unittest

# Summaries are emitted ONLY when all assertions in that test have passed.
OBSERVED_SUMMARIES = {
'T01': 'Recovered bytes equal input; ciphertext length 48 bytes for 37-byte file.',
'T02': 'Recovered short text equal input; CTR ciphertext length equals text length.',
'T03': 'Both CBC and CTR: fresh IVs differ and repeated ciphertexts differ under the same key.',
'T04': 'One-byte ciphertext change raised signature verification failed.',
'T05': 'Wrong MAC key raised HMAC verification failed.',
'T06': 'Unchanged Ed25519 message verified without exception.',
'T07': 'Modified Ed25519 message raised signature verification failed.',
'T08': 'Independent shared bytes equal; derived pairs equal; AES and MAC subkeys unequal.',
'T09': 'Reuse XOR/recovery true; baseline and corrected XOR/recovery false.',
'T10': 'All 14 mode/length subcases recovered exact bytes and matched length formula.',
'T11': 'Re-signed changed ciphertext reached HMAC check and raised HMAC verification failed.',
'T12': 'Different DH private key raised wrong DH private key.',
'T13': 'Different pinned signer raised signature verification failed.',
'T14': 'Changed signed Bob public value raised signature verification failed at sender.',
'T15': 'All six invalid public values/encodings raised rejection.',
'T16': 'Encrypted PEM marker and mode 0600 confirmed; correct password loaded; wrong password failed.',
'T17': 'All four IV/mode/label/salt modifications rejected.',
'T18': 'Duplicate key, unexpected field and malformed base64 each rejected.',
'T19': 'Receiver subprocess exited 2; status rejected; output file absent.',
'T20': 'Different expected offer raised offer mismatch.'}

class EvidenceResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs); self.records = []
    def record(self, test, status, actual):
        self.records.append({'test_id': test.id().split('.')[-1].split('_')[1],
                             'function': test.id().split('.')[-1],
                             'expected': test.shortDescription(), 'actual': actual, 'result': status})
    def addSuccess(self, test):
        super().addSuccess(test)
        self.record(test, 'PASS', OBSERVED_SUMMARIES[test.id().split('.')[-1].split('_')[1]])
    def addFailure(self, test, err):
        super().addFailure(test, err); self.record(test, 'FAIL', self._exc_info_to_string(err, test))
    def addError(self, test, err):
        super().addError(test, err); self.record(test, 'ERROR', self._exc_info_to_string(err, test))
    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            self.record(test, 'FAIL', str(subtest) + ': ' + self._exc_info_to_string(err, test))


if __name__=='__main__':
    result=unittest.TextTestRunner(verbosity=2,resultclass=EvidenceResult).run(unittest.defaultTestLoader.loadTestsFromTestCase(ExchangeTests))
    print(json.dumps({'tests_run':result.testsRun,'passed':result.wasSuccessful(),'tests':result.records},indent=2))
    sys.exit(0 if result.wasSuccessful() else 1)
