
from django.urls import path, reverse_lazy
from django.contrib.auth import views as auth_views

from . import views


urlpatterns = [

    # Home
    path('', views.home, name='home'),

    # Registration and Login
    path('register/', views.register, name='register'),
    path('login/', views.user_login, name='login'),
    path('logout/', views.user_logout, name='logout'),

    # Dashboard
    path('dashboard/', views.dashboard, name='dashboard'),

    # Profile Management
    path('update-profile/', views.update_profile, name='update_profile'),
    path('change-password/', views.change_password, name='change_password'),
    path('upload-picture/', views.upload_profile_picture, name='upload_profile_picture'),
    path('account-settings/', views.account_settings, name='account_settings'),

    # Password Reset
    path(
        'password-reset/',
        auth_views.PasswordResetView.as_view(
            template_name='accounts/password_reset.html',
            email_template_name='accounts/password_reset_email.html',
            subject_template_name='accounts/password_reset_subject.txt',
            success_url=reverse_lazy('password_reset_done')
        ),
        name='password_reset'
    ),

    path(
        'password-reset/done/',
        auth_views.PasswordResetDoneView.as_view(
            template_name='accounts/password_reset_done.html'
        ),
        name='password_reset_done'
    ),

    path(
        'reset/<uidb64>/<token>/',
        auth_views.PasswordResetConfirmView.as_view(
            template_name='accounts/password_reset_confirm.html'
        ),
        name='password_reset_confirm'
    ),

    path(
        'reset/done/',
        auth_views.PasswordResetCompleteView.as_view(
            template_name='accounts/password_reset_complete.html'
        ),
        name='password_reset_complete'
    ),

    # Email Verification
    path(
        'verify-email/<uidb64>/<token>/',
        views.email_verification_confirm,
        name='email_verification_confirm'
    ),

    # Resend Verification
    path(
        'resend-verification/',
        views.resend_verification,
        name='resend_verification'
    ),

    # Delete Own Account
    path(
        'delete-account/',
        views.delete_account,
        name='delete_account'
    ),

    # User Management
    path(
        'users/',
        views.user_list,
        name='user_list'
    ),

    path(
        'users/<int:user_id>/',
        views.user_detail,
        name='user_detail'
    ),

    path(
        'users/<int:user_id>/edit/',
        views.user_update,
        name='user_update'
    ),

    path(
        'users/<int:user_id>/delete/',
        views.admin_delete_user,
        name='admin_delete_user'
    ),

    # Admin Dashboard
    path(
        'admin-dashboard/',
        views.admin_dashboard,
        name='admin_dashboard'
    ),

]
