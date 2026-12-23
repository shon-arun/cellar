from django.urls import path

from . import views

app_name = 'vault'

urlpatterns = [
    path('', views.file_list, name='file_list'),
    path('upload/', views.file_upload, name='file_upload'),
    path('<uuid:file_id>/', views.file_detail, name='file_detail'),
    path('<uuid:file_id>/download/', views.file_download, name='file_download'),
    path('<uuid:file_id>/edit/', views.file_edit, name='file_edit'),
    path('<uuid:file_id>/delete/', views.file_delete, name='file_delete'),
]