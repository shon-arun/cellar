from django.urls import path

from . import views

app_name = 'vault'

urlpatterns = [
    path('', views.file_list, name='file_list'),
    path('upload/', views.file_upload, name='file_upload'),
    path('folders/new/', views.folder_create, name='folder_create'),
    path('folders/<uuid:folder_id>/edit/', views.folder_edit, name='folder_edit'),
    path('folders/<uuid:folder_id>/delete/', views.folder_delete, name='folder_delete'),
    path('<uuid:file_id>/', views.file_detail, name='file_detail'),
    path('<uuid:file_id>/download/', views.file_download, name='file_download'),
    path('<uuid:file_id>/edit/', views.file_edit, name='file_edit'),
    path('<uuid:file_id>/delete/', views.file_delete, name='file_delete'),
]