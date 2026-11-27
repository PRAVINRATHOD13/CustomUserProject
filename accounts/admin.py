
from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from .models import CustomUser


@admin.register(CustomUser)
class CustomUserAdmin(UserAdmin):

    # Email verification cannot be manually edited
    readonly_fields = ('email_verified',)

    # User Details
    fieldsets = UserAdmin.fieldsets + (
        ('Additional Information', {
            'fields': (
                'phone',
                'city',
                'email_verified',
                'profile_picture',
            )
        }),
    )

    # Add New User
    add_fieldsets = UserAdmin.add_fieldsets + (
        ('Additional Information', {
            'fields': (
                'phone',
                'city',
                'profile_picture',
            )
        }),
    )

    # User List Columns
    list_display = (
        'username',
        'email',
        'phone',
        'city',
        'email_verified',
        'is_staff',
        'is_active',
    )

    # Search Users
    search_fields = (
        'username',
        'email',
        'phone',
        'city',
    )

    # Filters
    list_filter = (
        'is_staff',
        'is_active',
        'email_verified',
    )
