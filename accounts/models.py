
from django.db import models
from django.contrib.auth.models import AbstractUser


class CustomUser(AbstractUser):

    # Additional User Information
    phone = models.CharField(
        max_length=15,
        blank=True
    )

    city = models.CharField(
        max_length=100,
        blank=True
    )

    # Email Verification
    email_verified = models.BooleanField(
        default=False
    )

    # Profile Picture
    profile_picture = models.ImageField(
        upload_to='profile_pictures/',
        blank=True,
        null=True
    )

    def __str__(self):
        return self.username
