
from django.shortcuts import render, redirect, get_object_or_404
from django.core.paginator import Paginator
from django.contrib import messages
from django.core.cache import cache
import hashlib
import logging

logger = logging.getLogger(__name__)

from django.contrib.auth import (
    authenticate,
    login,
    logout,
    get_user_model,
    update_session_auth_hash,
)
from django.contrib.auth.decorators import (
    login_required,
    user_passes_test,
)
from django.contrib.auth.forms import PasswordChangeForm
from django.contrib.auth.hashers import check_password

from django.db.models import Count, Q
from django.db.models.functions import TruncMonth

from django.core.mail import send_mail
from django.template.loader import render_to_string
from django.utils.encoding import force_bytes
from django.utils.http import (
    urlsafe_base64_decode,
    urlsafe_base64_encode,
)
from django.conf import settings

from .tokens import email_verification_token

from .forms import (
    CustomUserRegistrationForm,
    CustomUserUpdateForm,
    ProfilePictureForm,
    AccountSettingsForm,
    DeleteAccountForm,
    AdminUserUpdateForm,
)


# ==========================================
# COMMON EMAIL VERIFICATION FUNCTION
# ==========================================

def send_verification_email(request, user):

    try:
        uid = urlsafe_base64_encode(force_bytes(user.pk))
        token = email_verification_token.make_token(user)

        context = {
            'user': user,
            'uid': uid,
            'token': token,
            'domain': request.get_host(),
            'protocol': 'https' if request.is_secure() else 'http',
        }

        subject = render_to_string(
            'accounts/email_verification_subject.txt',
            context
        ).strip()

        message = render_to_string(
            'accounts/email_verification_email.html',
            context
        )

        send_mail(
            subject,
            message,
            settings.DEFAULT_FROM_EMAIL,
            [user.email],
            fail_silently=False,
        )

        return True

    except Exception:
        logger.exception(
            "Failed to send verification email to user ID %s",
            user.pk
        )
        return False


# ==========================================
# HOME PAGE
# ==========================================

def home(request):
    return redirect('dashboard')


# ==========================================
# USER REGISTRATION
# ==========================================

def register(request):

    if request.method == 'POST':

        form = CustomUserRegistrationForm(request.POST)

        if form.is_valid():

            user = form.save(commit=False)
            user.email_verified = False
            user.save()

            email_sent = send_verification_email(
                request,
                user
            )

            if email_sent:

                messages.success(
                    request,
                    'Registration successful! Please verify your email.'
                )

            else:

                messages.warning(
                    request,
                    'Account created, but verification email could not be sent. Please resend it.'
                )

            return redirect('login')

    else:
        form = CustomUserRegistrationForm()

    return render(
        request,
        'accounts/register.html',
        {'form': form}
    )



# ==========================================
# USER LOGIN WITH BRUTE-FORCE PROTECTION
# ==========================================

def user_login(request):

    if request.method == 'POST':

        username = request.POST.get(
            'username', ''
        ).strip()

        password = request.POST.get(
            'password', ''
        )

        # Get client IP address
        ip_address = request.META.get(
            'REMOTE_ADDR',
            'unknown'
        )

        # Create a unique key for username and IP
        login_identifier = (
            f"{username.lower()}_{ip_address}"
        )

        hashed_identifier = hashlib.sha256(
            login_identifier.encode()
        ).hexdigest()

        cache_key = f"login_attempts_{hashed_identifier}"

        # Maximum 5 failed attempts
        max_attempts = 5

        # Lockout duration: 5 minutes
        lockout_time = 300

        attempts = cache.get(cache_key, 0)

        # Check whether account is temporarily locked
        if attempts >= max_attempts:

            messages.error(
                request,
                'Too many failed login attempts. Please try again after 5 minutes.'
            )

            return render(
                request,
                'accounts/login.html'
            )

        # Authenticate user
        user = authenticate(
            request,
            username=username,
            password=password
        )

        if user is not None:

            # Reset failed attempts after correct password
            cache.delete(cache_key)

            # Check email verification
            if not user.email_verified:

                messages.error(
                    request,
                    'Please verify your email before login!'
                )

                return redirect('login')

            login(request, user)

            messages.success(
                request,
                'Login successful!'
            )

            return redirect('dashboard')

        else:

            # Increase failed login attempts
            attempts += 1

            cache.set(
                cache_key,
                attempts,
                timeout=lockout_time
            )

            if attempts >= max_attempts:

                messages.error(
                    request,
                    'Too many failed login attempts. Login is temporarily blocked for 5 minutes.'
                )

            else:

                remaining = max_attempts - attempts

                messages.error(
                    request,
                    f'Invalid username or password! {remaining} attempts remaining.'
                )

    return render(
        request,
        'accounts/login.html'
    )



# ==========================================
# USER DASHBOARD
# ==========================================

@login_required(login_url='login')
def dashboard(request):

    return render(
        request,
        'accounts/dashboard.html'
    )


# ==========================================
# USER LOGOUT
# ==========================================

def user_logout(request):

    if request.method == 'POST':

        logout(request)

        messages.success(
            request,
            'You have logged out successfully!'
        )

        return redirect('login')

    return redirect('dashboard')


# ==========================================
# UPDATE USER PROFILE
# ==========================================

@login_required(login_url='login')
def update_profile(request):

    if request.method == 'POST':

        old_email = request.user.email

        form = CustomUserUpdateForm(
            request.POST,
            instance=request.user
        )

        if form.is_valid():

            user = form.save()

            # Check whether email changed
            if user.email.strip().lower() != old_email.strip().lower():

                user.email_verified = False
                user.save(update_fields=['email_verified'])

                email_sent = send_verification_email(
                    request,
                    user
                )

                if email_sent:

                    messages.warning(
                        request,
                        'Email changed. Please verify your new email address.'
                    )

                else:

                    messages.warning(
                        request,
                        'Email changed, but verification email could not be sent. Please resend verification.'
                    )

            else:

                messages.success(
                    request,
                    'Profile updated successfully!'
                )

            return redirect('dashboard')

    else:

        form = CustomUserUpdateForm(
            instance=request.user
        )

    return render(
        request,
        'accounts/update_profile.html',
        {'form': form}
    )


# ==========================================
# CHANGE PASSWORD
# ==========================================

@login_required(login_url='login')
def change_password(request):

    if request.method == 'POST':

        form = PasswordChangeForm(
            user=request.user,
            data=request.POST
        )

        if form.is_valid():

            user = form.save()

            update_session_auth_hash(
                request,
                user
            )

            messages.success(
                request,
                'Password changed successfully!'
            )

            return redirect('dashboard')

    else:

        form = PasswordChangeForm(
            user=request.user
        )

    return render(
        request,
        'accounts/change_password.html',
        {'form': form}
    )


# ==========================================
# UPLOAD PROFILE PICTURE
# ==========================================

@login_required(login_url='login')
def upload_profile_picture(request):

    if request.method == 'POST':

        form = ProfilePictureForm(
            request.POST,
            request.FILES,
            instance=request.user
        )

        if form.is_valid():

            form.save()

            messages.success(
                request,
                'Profile picture uploaded successfully!'
            )

            return redirect('dashboard')

    else:

        form = ProfilePictureForm(
            instance=request.user
        )

    return render(
        request,
        'accounts/upload_profile_picture.html',
        {'form': form}
    )


# ==========================================
# ACCOUNT SETTINGS
# ==========================================

@login_required(login_url='login')
def account_settings(request):

    if request.method == 'POST':

        old_email = request.user.email

        form = AccountSettingsForm(
            request.POST,
            instance=request.user
        )

        if form.is_valid():

            user = form.save()

            if user.email.strip().lower() != old_email.strip().lower():

                user.email_verified = False
                user.save(update_fields=['email_verified'])

                email_sent = send_verification_email(
                    request,
                    user
                )

                if email_sent:

                    messages.warning(
                        request,
                        'Email changed. Please verify your new email address.'
                    )

                else:

                    messages.warning(
                        request,
                        'Email changed, but verification email could not be sent. Please resend verification.'
                    )

            else:

                messages.success(
                    request,
                    'Account settings updated successfully!'
                )

            return redirect('dashboard')

    else:

        form = AccountSettingsForm(
            instance=request.user
        )

    return render(
        request,
        'accounts/account_settings.html',
        {'form': form}
    )



# ==========================================
# EMAIL VERIFICATION
# ==========================================

def email_verification_confirm(request, uidb64, token):

    User = get_user_model()

    try:
        uid = urlsafe_base64_decode(uidb64).decode()
        user = User.objects.get(pk=uid)

    except (
        TypeError,
        ValueError,
        OverflowError,
        User.DoesNotExist
    ):
        user = None

    # Check user and verification token
    if (
        user is not None
        and email_verification_token.check_token(user, token)
    ):

        # Verify only after POST confirmation
        if request.method == 'POST':

            if not user.email_verified:

                user.email_verified = True

                user.save(
                    update_fields=['email_verified']
                )

            messages.success(
                request,
                'Email verified successfully!'
            )

            return render(
                request,
                'accounts/email_verification_success.html'
            )

        # Already verified
        if user.email_verified:

            messages.info(
                request,
                'Your email is already verified.'
            )

            return render(
                request,
                'accounts/email_verification_success.html'
            )

        # Show confirmation page on GET
        return render(
            request,
            'accounts/email_verification_confirm.html'
        )

    # Invalid or expired token
    return render(
        request,
        'accounts/email_verification_failed.html'
    )




# ==========================================
# RESEND EMAIL VERIFICATION WITH RATE LIMIT
# ==========================================

def resend_verification(request):

    if request.method == 'POST':

        email = request.POST.get(
            'email',
            ''
        ).strip()

        # Get client IP address
        ip_address = request.META.get(
            'REMOTE_ADDR',
            'unknown'
        )

        # Create a compact cache key without storing the raw IP in its name.
        ip_hash = hashlib.sha256(ip_address.encode()).hexdigest()
        cache_key = f"resend_verification_{ip_hash}"

        # Allow one request per 60 seconds
        allowed = cache.add(
            cache_key,
            True,
            timeout=60
        )

        if not allowed:

            messages.warning(
                request,
                'Please wait 60 seconds before requesting another verification email.'
            )

            return redirect('resend_verification')

        User = get_user_model()

        users = User.objects.filter(
            email__iexact=email,
            email_verified=False,
            is_active=True
        )

        for user in users:

            send_verification_email(
                request,
                user
            )

        # Generic message to protect account privacy
        messages.success(
            request,
            'If an eligible account exists, a verification email has been sent.'
        )

        return redirect('login')

    return render(
        request,
        'accounts/resend_verification.html'
    )


# ==========================================
# DELETE OWN USER ACCOUNT
# ==========================================

@login_required(login_url='login')
def delete_account(request):

    if request.method == 'POST':

        form = DeleteAccountForm(request.POST)

        if form.is_valid():

            password = form.cleaned_data['password']

            if check_password(
                password,
                request.user.password
            ):

                user = request.user

                logout(request)

                user.delete()

                messages.success(
                    request,
                    'Your account has been deleted successfully!'
                )

                return redirect('login')

            else:

                messages.error(
                    request,
                    'Incorrect password! Account not deleted.'
                )

    else:

        form = DeleteAccountForm()

    return render(
        request,
        'accounts/delete_account.html',
        {'form': form}
    )


# ==========================================
# CHECK ADMIN / STAFF PERMISSION
# ==========================================

def is_staff_user(user):

    return user.is_authenticated and user.is_staff



# ==========================================
# USER LIST WITH VIEW PERMISSION
# ==========================================

@login_required(login_url='login')
@user_passes_test(is_staff_user, login_url='login')
def user_list(request):

    if not request.user.has_perm('accounts.view_customuser'):

        messages.error(
            request,
            'You do not have permission to view users.'
        )

        return redirect('dashboard')

    User = get_user_model()

    users = User.objects.all().order_by('-date_joined')

    search_query = request.GET.get('search', '').strip()

    if search_query:
        users = users.filter(
            Q(username__icontains=search_query) |
            Q(email__icontains=search_query)
        )

    status_filter = request.GET.get('status', '')

    if status_filter == 'active':
        users = users.filter(is_active=True)

    elif status_filter == 'inactive':
        users = users.filter(is_active=False)

    verification_filter = request.GET.get('verification', '')

    if verification_filter == 'verified':
        users = users.filter(email_verified=True)

    elif verification_filter == 'unverified':
        users = users.filter(email_verified=False)

    total_filtered_users = users.count()

    paginator = Paginator(users, 5)

    page_number = request.GET.get('page')

    page_obj = paginator.get_page(page_number)

    context = {
        'page_obj': page_obj,
        'search_query': search_query,
        'status_filter': status_filter,
        'verification_filter': verification_filter,
        'total_filtered_users': total_filtered_users,
    }

    return render(
        request,
        'accounts/user_list.html',
        context
    )



# ==========================================
# USER DETAIL WITH VIEW PERMISSION
# ==========================================

@login_required(login_url='login')
@user_passes_test(is_staff_user, login_url='login')
def user_detail(request, user_id):

    if not request.user.has_perm('accounts.view_customuser'):

        messages.error(
            request,
            'You do not have permission to view user details.'
        )

        return redirect('dashboard')

    User = get_user_model()

    user = get_object_or_404(
        User,
        id=user_id
    )

    context = {
        'user_obj': user
    }

    return render(
        request,
        'accounts/user_detail.html',
        context
    )




# ==========================================
# ADMIN UPDATE USER WITH PERMISSION CHECK
# ==========================================

@login_required(login_url='login')
@user_passes_test(is_staff_user, login_url='login')
def user_update(request, user_id):

    User = get_user_model()

    user = get_object_or_404(
        User,
        id=user_id
    )

    # Check change permission
    if not request.user.has_perm('accounts.change_customuser'):

        messages.error(
            request,
            'You do not have permission to update users.'
        )

        return redirect(
            'user_detail',
            user_id=user.id
        )

    # Staff cannot modify superuser accounts
    if user.is_superuser and not request.user.is_superuser:

        messages.error(
            request,
            'You do not have permission to modify this account.'
        )

        return redirect(
            'user_detail',
            user_id=user.id
        )

    if request.method == 'POST':

        old_email = user.email
        old_email_verified = user.email_verified

        form = AdminUserUpdateForm(
            request.POST,
            instance=user
        )

        if form.is_valid():

            updated_user = form.save(commit=False)

            email_changed = (
                updated_user.email.strip().lower()
                != old_email.strip().lower()
            )

            # Email verification must happen through the verification link,
            # not by changing a checkbox in the admin edit form.
            updated_user.email_verified = (
                False if email_changed else old_email_verified
            )

            updated_user.save()

            if email_changed:

                email_sent = send_verification_email(
                    request,
                    updated_user
                )

                if email_sent:

                    messages.warning(
                        request,
                        'User email updated. Verification email sent to the new address.'
                    )

                else:

                    messages.warning(
                        request,
                        'Email updated, but verification email could not be sent.'
                    )

            else:

                messages.success(
                    request,
                    'User updated successfully!'
                )

            return redirect(
                'user_detail',
                user_id=user.id
            )

    else:

        form = AdminUserUpdateForm(
            instance=user
        )

    return render(
        request,
        'accounts/user_update.html',
        {
            'form': form,
            'user_obj': user
        }
    )





# ==========================================
# ADMIN DELETE USER WITH PERMISSION CHECK
# ==========================================

@login_required(login_url='login')
@user_passes_test(is_staff_user, login_url='login')
def admin_delete_user(request, user_id):

    User = get_user_model()

    user = get_object_or_404(
        User,
        id=user_id
    )

    # Check delete permission
    if not request.user.has_perm('accounts.delete_customuser'):

        messages.error(
            request,
            'You do not have permission to delete users.'
        )

        return redirect('user_detail', user_id=user.id)

    # Prevent deleting own account
    if user.pk == request.user.pk:

        messages.error(
            request,
            'You cannot delete your own account here!'
        )

        return redirect('user_detail', user_id=user.id)

    # Protect Superuser accounts
    if user.is_superuser:

        messages.error(
            request,
            'Superuser account cannot be deleted here!'
        )

        return redirect('user_detail', user_id=user.id)

    # Delete only through POST
    if request.method == 'POST':

        user.delete()

        messages.success(
            request,
            'User deleted successfully!'
        )

        return redirect('user_list')

    return render(
        request,
        'accounts/admin_delete_user.html',
        {'user_obj': user}
    )




# ==========================================
# ADMIN DASHBOARD WITH VIEW PERMISSION
# ==========================================

@login_required(login_url='login')
@user_passes_test(is_staff_user, login_url='login')
def admin_dashboard(request):

    if not request.user.has_perm('accounts.view_customuser'):

        messages.error(
            request,
            'You do not have permission to access the Admin Dashboard.'
        )

        return redirect('dashboard')

    User = get_user_model()

    # User Statistics
    total_users = User.objects.count()

    active_users = User.objects.filter(
        is_active=True
    ).count()

    inactive_users = User.objects.filter(
        is_active=False
    ).count()

    verified_users = User.objects.filter(
        email_verified=True
    ).count()

    unverified_users = User.objects.filter(
        email_verified=False
    ).count()

    # Monthly Registration Statistics
    monthly_users = (
        User.objects
        .annotate(month=TruncMonth('date_joined'))
        .values('month')
        .annotate(total=Count('id'))
        .order_by('month')
    )

    months = [
        item['month'].strftime('%b %Y')
        for item in monthly_users
        if item['month'] is not None
    ]

    registration_counts = [
        item['total']
        for item in monthly_users
        if item['month'] is not None
    ]

    # Recent Registered Users
    recent_users = User.objects.order_by(
        '-date_joined'
    )[:5]

    # Dashboard Context
    context = {
        'total_users': total_users,
        'active_users': active_users,
        'inactive_users': inactive_users,
        'verified_users': verified_users,
        'unverified_users': unverified_users,
        'months': months,
        'registration_counts': registration_counts,
        'recent_users': recent_users,
    }

    return render(
        request,
        'accounts/admin_dashboard.html',
        context
    )
