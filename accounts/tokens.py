
from django.contrib.auth.tokens import PasswordResetTokenGenerator


class EmailVerificationTokenGenerator(PasswordResetTokenGenerator):

    def _make_hash_value(self, user, timestamp):

        return (
            str(user.pk)
            + str(timestamp)
            + str(user.email)
            + str(user.email_verified)
        )


# Email Verification Token
email_verification_token = EmailVerificationTokenGenerator()
