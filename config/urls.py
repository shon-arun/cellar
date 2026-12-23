"""
URL configuration for config project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/6.1/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
from django.conf import settings
from django.conf.urls.static import static
from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.core.exceptions import PermissionDenied
from django.templatetags.static import static as static_url
from django.urls import include, path
from django.views import defaults as default_views
from django.views.generic.base import RedirectView

from core import views as core_views

urlpatterns = [
    path('favicon.ico', RedirectView.as_view(url=static_url('img/favicon.svg'), permanent=False)),
    path('admin/', admin.site.urls),
    path('accounts/login/', auth_views.LoginView.as_view(), name='login'),
    path('accounts/logout/', auth_views.LogoutView.as_view(), name='logout'),
    path(
        'accounts/password_change/',
        core_views.CellarPasswordChangeView.as_view(),
        name='password_change',
    ),
    path('vault/', include('vault.urls')),
    path('', include('core.urls')),
]

if settings.DEBUG:
    urlpatterns += [
        path(
            '_errors/404/',
            default_views.page_not_found,
            kwargs={'exception': Exception('Page not found')},
        ),
        path(
            '_errors/403/',
            default_views.permission_denied,
            kwargs={'exception': PermissionDenied()},
        ),
    ]
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
