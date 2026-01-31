import itertools

class DictionaryGenerator:
    """
    Generates targeted wordlists based on user inputs and patterns.
    """
    def __init__(self, seed_words=None):
        self.seed_words = seed_words if seed_words else []
        self.wordlist = set()

    def add_seed(self, word):
        self.seed_words.append(word)

    def generate_patterns(self, include_numbers=True, include_symbols=True, year_range=None):
        """
        Generates passwords based on patterns:
        - seed + year (e.g., name2023)
        - seed + symbol (e.g., name!)
        """
        years = []
        if year_range:
            start, end = year_range
            years = [str(y) for y in range(start, end + 1)]
        else:
            # Default common years
            years = ["2023", "2024", "2025", "123", "1234"]

        symbols = ["!", "@", "#", "$", "%", "&"] if include_symbols else []

        for seed in self.seed_words:
            # Base
            self.wordlist.add(seed)
            
            # Seed + Numbers
            if include_numbers:
                for year in years:
                    self.wordlist.add(f"{seed}{year}")
                    self.wordlist.add(f"{year}{seed}")

            # Seed + Symbols
            if include_symbols:
                for sym in symbols:
                    self.wordlist.add(f"{seed}{sym}")
                    self.wordlist.add(f"{sym}{seed}")
            
            # Seed + Num + Sym
            if include_numbers and include_symbols:
                for year in years:
                    for sym in symbols:
                        self.wordlist.add(f"{seed}{year}{sym}")

    def apply_mutations(self, leetspeak=False, case_toggle=False):
        """
        Applies mutations to the current wordlist.
        """
        new_words = set()
        
        leet_map = {'a': '4', 'e': '3', 'i': '1', 'o': '0', 's': '5', 't': '7'}

        for word in self.wordlist:
            # Case Toggling (Simple: Title, Upper, Lower)
            if case_toggle:
                new_words.add(word.lower())
                new_words.add(word.upper())
                new_words.add(word.capitalize())

            # Leetspeak
            if leetspeak:
                word_lower = word.lower()
                leet_word = ""
                for char in word_lower:
                    leet_word += leet_map.get(char, char)
                new_words.add(leet_word)
        
        self.wordlist.update(new_words)

    def stream_crunch_to_file(self, min_len, max_len, charset, filepath):
        """
        Generates permutations (crunch mode) and writes directly to file to save memory.
        """
        count = 0
        try:
            with open(filepath, 'w') as f:
                for length in range(min_len, max_len + 1):
                    for p in itertools.product(charset, repeat=length):
                        word = "".join(p)
                        f.write(word + "\n")
                        count += 1
                        if count % 100000 == 0:
                            print(f"Generated {count} words...", end='\r')
            print(f"Generated {count} words.          ")
            return count, filepath
        except IOError as e:
            print(f"Error saving wordlist: {e}")
            return 0, None

    def save_to_file(self, filepath):
        """
        Saves the generated wordlist to a file.
        """
        try:
            with open(filepath, 'w') as f:
                for word in sorted(self.wordlist):
                    f.write(f"{word}\n")
            return len(self.wordlist), filepath
        except IOError as e:
            print(f"Error saving wordlist: {e}")
            return 0, None
