from abc import ABC, abstractmethod

class HashExtractor(ABC):
    """
    Abstract base class for hash extraction modules.
    """
    
    @abstractmethod
    def extract(self, source_path):
        """
        Extracts hashes from the given source path.
        Returns a list of dictionaries with keys: 'username', 'hash', 'algorithm', 'meta'.
        """
        pass
    
    @abstractmethod
    def validate_source(self, source_path):
        """
        Validates if the source file exists and is readable/valid.
        """
        pass
