import os
from .base import HashExtractor
from core.logger import logger

import subprocess
import ctypes

class WindowsExtractor(HashExtractor):
    """
    Extracts hashes from Windows systems.
    
    Supports:
    1. Parsing offline PWDUMP formatted files.
    2. Live Extraction: Exports SAM and SYSTEM hives if run as Admin.
    """
    
    def is_admin(self):
        try:
            return ctypes.windll.shell32.IsUserAnAdmin()
        except:
            return False

    def capture_hives(self):
        """
        Attempts to export SAM and SYSTEM hives using 'reg save'.
        Returns paths to saved files or None.
        """
        if not self.is_admin():
            logger.error("Live extraction requires Administrator privileges.")
            print("[-] Error: Live extraction requires Administrator privileges. Run as Admin.")
            return None
            
        print("[*] Attempting to export SAM and SYSTEM hives...")
        try:
            # Export to current directory
            subprocess.run("reg save HKLM\\SAM sam.hive /y", shell=True, check=True)
            subprocess.run("reg save HKLM\\SYSTEM system.hive /y", shell=True, check=True)
            print("[+] Successfully exported 'sam.hive' and 'system.hive' to current directory.")
            print("[*] Note: These binary hives must be parsed offline using tools like 'impacket-secretsdump' or 'samdump2'.")
            print("[*] This tool currently only parses text-based PWDUMP formats directly for analysis.")
            return ['sam.hive', 'system.hive']
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to export hives: {e}")
            print(f"[-] Error executing reg save: {e}")
            return None

    def validate_source(self, source_path):
        if not os.path.exists(source_path):
            logger.error(f"Source file not found: {source_path}")
            return False
        return True

    def extract(self, source_path=None):
        """
        If source_path is None: Attempts Live Extraction (reg save).
        If source_path is File: Parsons PWDUMP format.
        """
        results = []
        
        if not source_path:
            # Live Extraction Mode
            hives = self.capture_hives()
            if hives:
                # We can't parse binary hives easily without deps, so just return empty
                # content but success status implies files are there.
                print("[*] Hives saved. Use a tool like secretsdump.py to convert to PWDUMP format for 'Cracking' module.")
            return results

        if not self.validate_source(source_path):
            return results

        try:
            with open(source_path, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line: 
                        continue
                    
                    # PWDUMP format: User:RID:LM:NTLM:::
                    parts = line.split(':')
                    if len(parts) >= 4:
                        username = parts[0]
                        rid = parts[1]
                        lm_hash = parts[2]
                        ntlm_hash = parts[3]
                        
                        # Basic validation of hex strings
                        if len(ntlm_hash) == 32:
                            
                            # Check for Empty Password
                            # NTLM Empty: 31d6cfe0d16ae931b73c59d7e0c089c0
                            # LM Empty: aad3b435b51404eeaad3b435b51404ee
                            NTLM_EMPTY = "31d6cfe0d16ae931b73c59d7e0c089c0"
                            LM_EMPTY = "aad3b435b51404eeaad3b435b51404ee"
                            
                            advice = "Algorithm: NTLM. Unsalted. Fast to crack. Use Hashcat mode 1000."
                            salt = None
                            
                            if ntlm_hash.lower() == NTLM_EMPTY:
                                advice = "Password is EMPTY. No cracking needed."
                            elif lm_hash.lower() != LM_EMPTY and lm_hash.lower() != ("0" * 32):
                                # If LM hash is present (not empty constant), suggest cracking it first
                                advice += " Weak LM hash detected! Crack LM first (Mode 3000) then case-adjust."

                            results.append({
                                'username': username,
                                'hash': ntlm_hash,
                                'algorithm': 'NTLM',
                                'is_salted': False,
                                'salt': None,
                                'recommendations': advice,
                                'meta': {'rid': rid, 'lm_hash': lm_hash}
                            })
        except Exception as e:
            logger.error(f"Error parsing Windows dump file: {e}")
            
        return results
