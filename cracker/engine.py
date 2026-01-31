# -*- coding: utf-8 -*-
# Copyright (c) 2026 Sahil Bhardwaj. All Rights Reserved.
# Password Cracking & Credential Attack Suite
# Licensed under the MIT License. See LICENSE file for details.

import hashlib
import binascii
import crypt
import platform
import itertools
import time

# For NTLM, we need a separate library or manual implementation.
# Since standard lib doesn't have NTLM (md4), we can try to use `hashlib.new('md4')`
# if OpenSSL provides it, otherwise we might need a fallback or strict dependency.
# Python 3.10+ generally supports md4 via OpenSSL legacy providers if configured,
# but it's often missing. We'll try/except it.

class PasswordCracker:
    def __init__(self):
        self.algorithms = {
            'MD5': self.check_md5,
            'SHA-256': self.check_sha256,
            'NTLM': self.check_ntlm,
            'Linux Shadow': self.check_crypt
        }

    def hash_ntlm(self, password):
        # NTLM is MD4(UTF-16LE(password))
        try:
            # Note: MD4 might not be available depending on OpenSSL config
            md4 = hashlib.new('md4')
            md4.update(password.encode('utf-16le'))
            return md4.hexdigest()
        except ValueError:
            # Fallback or error if MD4 not supported
            return None

    def check_md5(self, password, target_hash):
        try:
            hashed = hashlib.md5(password.encode()).hexdigest()
            return hashed.lower() == target_hash.lower()
        except: return False

    def check_sha256(self, password, target_hash):
        try:
            hashed = hashlib.sha256(password.encode()).hexdigest()
            return hashed.lower() == target_hash.lower()
        except: return False

    def check_ntlm(self, password, target_hash):
        ntlm = self.hash_ntlm(password)
        if ntlm:
            return ntlm.lower() == target_hash.lower()
        return False

    def check_crypt(self, password, target_hash):
        # Standard valid crypt/shadow hash usually starts with $id$salt$encrypted
        # crypt.crypt(word, salt) should match the full string.
        try:
            # Extract salt from the target hash (everything up to the last $)
            # e.g. $6$salt$hash -> salt is $6$salt$
            if target_hash.count('$') < 2:
                return False
            
            # Using the full hash as salt often works because crypt() extracts the salt part automatically
            crypted = crypt.crypt(password, target_hash)
            return crypted == target_hash
        except Exception:
            return False

    def crack_single(self, target_hash, wordlist_path, algo_name):
        """
        Yields results immediately when found.
        """
        if algo_name not in self.algorithms:
            raise ValueError(f"Algorithm {algo_name} not supported.")
            
        print("[*] Mode: Dictionary Attack")
        check_func = self.algorithms[algo_name]
        
        # Pre-check simple 'ntlm' availability
        if algo_name == 'NTLM' and not self.hash_ntlm('test'):
             print("[-] Warning: MD4/NTLM hashing not supported by this system's OpenSSL.")
             return None

        try:
            with open(wordlist_path, 'r', encoding='latin-1') as f:
                for line in f:
                    word = line.strip()
                    if check_func(word, target_hash):
                        return word
        except FileNotFoundError:
            raise FileNotFoundError(f"Wordlist not found: {wordlist_path}")
        
        return None

    def crack_brute_force(self, target_hash, algo_name, charset, min_len, max_len):
        """
        Runtime Brute Force. Generates candidates on the fly.
        """
        if algo_name not in self.algorithms:
            raise ValueError(f"Algorithm {algo_name} not supported.")
            
        print(f"[*] Mode: Brute Force Attack (Length {min_len}-{max_len})")
        
        check_func = self.algorithms[algo_name]
        start_time = time.time()
        
        count = 0
        try:
            for length in range(min_len, max_len + 1):
                print(f"[*] Checking length {length}...")
                for p in itertools.product(charset, repeat=length):
                    word = "".join(p)
                    
                    if check_func(word, target_hash):
                        return word
                        
                    count += 1
                    if count % 100000 == 0:
                        elapsed = time.time() - start_time
                        rate = count / elapsed if elapsed > 0 else 0
                        print(f"    Tested {count} passwords... ({rate:.0f} p/s) [Current: {word}]", end='\r')
                        
        except KeyboardInterrupt:
            print("\n[!] Attack interrupted by user.")
            return None
            
        return None

