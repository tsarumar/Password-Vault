import string
import secrets


class PasswordGenerator:
    """
    Makes random passwords. Uses `secrets` rather than `random` because
    `random` is predictable if you know the seed, which is fine for a dice
    roll and not fine for a password.
    """

    LOWER = string.ascii_lowercase
    UPPER = string.ascii_uppercase
    DIGITS = string.digits
    SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"

    def generate(self, length=16, use_upper=True, use_digits=True, use_symbols=True):
        if length < 4:
            raise ValueError("length must be at least 4")

        pools = [self.LOWER]
        if use_upper:
            pools.append(self.UPPER)
        if use_digits:
            pools.append(self.DIGITS)
        if use_symbols:
            pools.append(self.SYMBOLS)

        # take one from each pool first so the result always contains
        # at least one of every character type that was asked for
        chars = [secrets.choice(pool) for pool in pools]
        everything = "".join(pools)
        chars += [secrets.choice(everything) for _ in range(length - len(chars))]

        # shuffle so the guaranteed characters are not always at the front
        secrets.SystemRandom().shuffle(chars)
        return "".join(chars)

    @staticmethod
    def strength(password):
        """Rough label so the user gets some feedback. Not a security guarantee."""
        if not password:
            return "empty"
        score = 0
        if len(password) >= 8:
            score += 1
        if len(password) >= 14:
            score += 1
        if any(c.islower() for c in password) and any(c.isupper() for c in password):
            score += 1
        if any(c.isdigit() for c in password):
            score += 1
        if any(not c.isalnum() for c in password):
            score += 1
        return ["very weak", "weak", "fair", "good", "strong", "very strong"][score]
