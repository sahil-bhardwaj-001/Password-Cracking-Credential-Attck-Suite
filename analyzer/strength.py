import math
import re

class PasswordAnalyzer:
    """
    Analyzes password strength based on length, complexity, and entropy.
    """
    
    def calculate_entropy(self, password):
        length = len(password)
        charset_size = 0
        
        if re.search(r'[a-z]', password): charset_size += 26
        if re.search(r'[A-Z]', password): charset_size += 26
        if re.search(r'[0-9]', password): charset_size += 10
        if re.search(r'[^a-zA-Z0-9]', password): charset_size += 33
        
        if charset_size == 0: return 0
        
        entropy = length * math.log2(charset_size)
        return entropy

    def analyze(self, password):
        entropy = self.calculate_entropy(password)
        length = len(password)
        
        score = 0
        recommendations = []
        
        # Length check
        if length < 8:
            recommendations.append("Increase length to at least 8 characters.")
        elif length >= 12:
            score += 2
        else:
            score += 1
            
        # Complexity check
        if re.search(r'[a-z]', password) and re.search(r'[A-Z]', password):
            score += 1
        else:
            recommendations.append("Use mix of upper and lower case.")
            
        if re.search(r'[0-9]', password):
            score += 1
        else:
            recommendations.append("Add numbers.")
            
        if re.search(r'[^a-zA-Z0-9]', password):
            score += 1
        else:
            recommendations.append("Add special characters.")

        # Entropy Check
        if entropy < 28:
            risk = "Critical"
        elif entropy < 36:
            risk = "High"
        elif entropy < 60:
            risk = "Medium"
        else:
            risk = "Low"
            score += 1

        return {
            'password': '*' * len(password), # Masked in output
            'length': length,
            'entropy': round(entropy, 2),
            'risk_level': risk,
            'score_out_of_5': min(score, 5),
            'recommendations': recommendations
        }
