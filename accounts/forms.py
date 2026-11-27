
from django import forms
from django.contrib.auth.forms import UserCreationForm

from .models import CustomUser


# Common Email Validation
class UniqueEmailMixin:

    def clean_email(self):

        email = self.cleaned_data.get('email', '').strip()

        if not email:
            raise forms.ValidationError(
                'Email address is required.'
            )

        users = CustomUser.objects.filter(
            email__iexact=email
        )

        if self.instance and self.instance.pk:
            users = users.exclude(pk=self.instance.pk)

        if users.exists():
            raise forms.ValidationError(
                'This email is already registered!'
            )

        return email.lower()


# User Registration Form
class CustomUserRegistrationForm(
    UniqueEmailMixin,
    UserCreationForm
):

    class Meta:
        model = CustomUser

        fields = [
            'username',
            'email',
            'phone',
            'city',
        ]

        widgets = {
            'username': forms.TextInput(attrs={
                'class': 'form-control',
                'placeholder': 'Enter username'
            }),
            'email': forms.EmailInput(attrs={
                'class': 'form-control',
                'placeholder': 'Enter email'
            }),
            'phone': forms.TextInput(attrs={
                'class': 'form-control',
                'placeholder': 'Enter phone number'
            }),
            'city': forms.TextInput(attrs={
                'class': 'form-control',
                'placeholder': 'Enter city'
            }),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.fields['email'].required = True

        self.fields['password1'].widget.attrs.update({
            'class': 'form-control',
            'placeholder': 'Enter password'
        })

        self.fields['password2'].widget.attrs.update({
            'class': 'form-control',
            'placeholder': 'Confirm password'
        })


# User Profile Update Form
class CustomUserUpdateForm(
    UniqueEmailMixin,
    forms.ModelForm
):

    class Meta:
        model = CustomUser

        fields = [
            'username',
            'email',
            'phone',
            'city',
        ]

        widgets = {
            'username': forms.TextInput(attrs={
                'class': 'form-control',
                'placeholder': 'Enter username'
            }),
            'email': forms.EmailInput(attrs={
                'class': 'form-control',
                'placeholder': 'Enter email'
            }),
            'phone': forms.TextInput(attrs={
                'class': 'form-control',
                'placeholder': 'Enter phone number'
            }),
            'city': forms.TextInput(attrs={
                'class': 'form-control',
                'placeholder': 'Enter city'
            }),
        }


# Profile Picture Upload Form
class ProfilePictureForm(forms.ModelForm):

    class Meta:
        model = CustomUser

        fields = ['profile_picture']

        widgets = {
            'profile_picture': forms.ClearableFileInput(attrs={
                'class': 'form-control',
                'accept': 'image/*'
            }),
        }


# User Account Settings Form
class AccountSettingsForm(
    UniqueEmailMixin,
    forms.ModelForm
):

    class Meta:
        model = CustomUser

        fields = [
            'username',
            'email',
        ]

        widgets = {
            'username': forms.TextInput(attrs={
                'class': 'form-control',
                'placeholder': 'Enter new username'
            }),
            'email': forms.EmailInput(attrs={
                'class': 'form-control',
                'placeholder': 'Enter new email'
            }),
        }


# Delete User Account Form
class DeleteAccountForm(forms.Form):

    password = forms.CharField(
        label='Enter Your Password',
        widget=forms.PasswordInput(attrs={
            'class': 'form-control',
            'placeholder': 'Enter your password'
        })
    )


# Admin User Update Form
class AdminUserUpdateForm(
    UniqueEmailMixin,
    forms.ModelForm
):

    class Meta:
        model = CustomUser

        # Email verification is intentionally excluded.
        fields = [
            'username',
            'email',
            'phone',
            'city',
            'is_active',
        ]

        widgets = {
            'username': forms.TextInput(attrs={
                'class': 'form-control'
            }),
            'email': forms.EmailInput(attrs={
                'class': 'form-control'
            }),
            'phone': forms.TextInput(attrs={
                'class': 'form-control'
            }),
            'city': forms.TextInput(attrs={
                'class': 'form-control'
            }),
            'is_active': forms.CheckboxInput(attrs={
                'class': 'form-check-input'
            }),
        }
