import math

class BruteForceSimulator:
    """
    Simulates cracking attempts to estimate time-to-crack.
    Does NOT actually crack passwords.
    """
    
    # Approximate hashes per second for a mid-range GPU (e.g. RTX 3060)
    # This varies wildly by algo; we'll use a baseline for MD5/NTLM and scale down for bcrypt.
    SPEED_BENCHMARKS = {
        'MD5': 20000000000,       # 20 GH/s
        'NTLM': 35000000000,      # 35 GH/s
        'SHA-256': 2000000000,    # 2 GH/s
        'SHA-512': 800000000,     # 800 MH/s
        'Blowfish (bcrypt)': 15000, # 15 kH/s (Very slow)
        'Unknown': 1000000        # Fallback
    }

    CHARSETS = {
        'lower': 26,
        'upper': 26,
        'digits': 10,
        'symbols': 33
    }
    
    def calculate_keyspace(self, length, use_lower=True, use_upper=True, use_digits=True, use_symbols=True):
        size = 0
        if use_lower: size += self.CHARSETS['lower']
        if use_upper: size += self.CHARSETS['upper']
        if use_digits: size += self.CHARSETS['digits']
        if use_symbols: size += self.CHARSETS['symbols']
        
        if size == 0: return 0
        return size ** length

    def estimate_time(self, algorithm, length, complexity_config):
        """
        Returns estimated seconds to crack.
        """
        keyspace = self.calculate_keyspace(length, **complexity_config)
        speed = self.SPEED_BENCHMARKS.get(algorithm, self.SPEED_BENCHMARKS['Unknown'])
        
        seconds = keyspace / speed
        return seconds, keyspace

    def format_duration(self, seconds):
        if seconds < 60: return f"{seconds:.2f} seconds"
        if seconds < 3600: return f"{seconds/60:.2f} minutes"
        if seconds < 86400: return f"{seconds/3600:.2f} hours"
        if seconds < 31536000: return f"{seconds/86400:.2f} days"
        return f"{seconds/31536000:.2f} years"

    def classify_feasibility(self, seconds):
        if seconds < 60: return "Trivial"
        if seconds < 86400: return "Weak" # < 1 Day
        if seconds < 2592000: return "Feasible" # < 30 Days
        if seconds < 31536000: return "Expensive" # < 1 Year
        return "Impractical"

    def simulate(self, algorithm, max_length=8, complexity_config=None):
        """
        Runs a simulation for lengths 1 to max_length.
        """
        if complexity_config is None:
            complexity_config = {'use_lower': True, 'use_upper': True, 'use_digits': True, 'use_symbols': True}
            
        results = []
        for length in range(1, max_length + 1):
            seconds, keyspace = self.estimate_time(algorithm, length, complexity_config)
            results.append({
                'length': length,
                'keyspace': keyspace,
                'time_seconds': seconds,
                'formatted_time': self.format_duration(seconds),
                'feasibility': self.classify_feasibility(seconds)
            })
        return results
