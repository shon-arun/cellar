from django.urls import path
from . import views

urlpatterns = [
    path('', views.home, name='home'),
    path('audit/', views.audit_log, name='audit_log'),
    path('profile/', views.user_profile, name='profile'),
    path('profile/edit/', views.profile_edit, name='profile_edit'),
    path('users/', views.user_list, name='user_list'),
    path('user/<str:username>/', views.user_profile, name='user_profile'),
]