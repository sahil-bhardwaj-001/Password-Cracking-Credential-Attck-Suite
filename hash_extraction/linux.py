import os
import subprocess
from .base import HashExtractor
from core.logger import logger

class LinuxExtractor(HashExtractor):
    """
    Extracts hashes from Linux /etc/shadow files.
    """
    
    def validate_source(self, source_path):
        if not os.path.exists(source_path):
            logger.error(f"Source file not found: {source_path}")
            return False
        # Basic check if it looks like a shadow file (optional)
        return True

    def read_file_content(self, path):
        """
        Attempts to read file content using direct open, then fallback to sudo cat.
        """
        try:
            with open(path, 'r') as f:
                return f.readlines()
        except PermissionError:
            logger.warning(f"Permission denied for {path}. Attempting fallback using sudo...")
            try:
                # Fallback: Try reading via sudo cat
                result = subprocess.check_output(['sudo', 'cat', path], stderr=subprocess.STDOUT)
                return result.decode('utf-8').splitlines()
            except (subprocess.CalledProcessError, FileNotFoundError):
                logger.error(f"Failed to read {path} even with sudo fallback.")
                return []
        except Exception as e:
            logger.error(f"Error reading file {path}: {e}")
            return []

    def extract(self, source_path=None):
        results = []
        
        # Default to live shadow file if no path provided
        if not source_path:
            source_path = '/etc/shadow'
            logger.info("Attempting live extraction from /etc/shadow...")
            
        # We skip standard validation if we are doing the sudo fallback dance, 
        # because the file might exist but be unreadable by current user.
        if not os.path.exists(source_path):
             logger.error(f"Source file not found: {source_path}")
             return results

        lines = self.read_file_content(source_path)
        
        for line in lines:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            
            parts = line.split(':')
            if len(parts) >= 2:
                username = parts[0]
                password_hash = parts[1]
                
                # Filter out locked/disabled accounts
                if password_hash in ['*', '!', '!!'] or password_hash.startswith('!'):
                    continue
                
                # Identify algorithm and salt
                algo = "Unknown"
                salt = "N/A"
                is_salted = False
                advice = "N/A"
                
                if password_hash.startswith('$'):
                     parts_hash = password_hash.split('$')
                     # Format: $id$salt$encrypted
                     # ['', '6', 'salt', 'encrypted']
                     if len(parts_hash) >= 3:
                         salt = parts_hash[2]
                         is_salted = True
                
                if password_hash.startswith('$1$'): 
                    algo = "MD5-Crypt"
                    advice = "Use Hashcat mode 500 or John 'md5crypt'. In CLI: Select 'Linux Shadow' algo."
                elif password_hash.startswith('$2a$') or password_hash.startswith('$2y$'): 
                    algo = "Blowfish (bcrypt)"
                    advice = "Very slow to crack. Use Hashcat mode 3200."
                elif password_hash.startswith('$5$'): 
                    algo = "SHA-256 (Salted)"
                    advice = "Use Hashcat mode 7400 or John 'sha256crypt'. In CLI: Select 'Linux Shadow' algo."
                elif password_hash.startswith('$6$'): 
                    algo = "SHA-512 (Salted)"
                    advice = "Use Hashcat mode 1800 or John 'sha512crypt'. In CLI: Select 'Linux Shadow' algo."
                elif password_hash.startswith('$y$'): 
                    algo = "Yescrypt"
                    advice = "Modern Linux hash. Use John the Ripper (latest)."
                
                results.append({
                    'username': username,
                    'hash': password_hash,
                    'algorithm': algo,
                    'is_salted': is_salted,
                    'salt': salt,
                    'recommendations': advice,
                    'meta': {'raw': line}
                })
            
        return results
