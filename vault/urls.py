from django.urls import path

from . import views

app_name = 'vault'

urlpatterns = [
    path('', views.file_list, name='file_list'),
    path('upload/', views.file_upload, name='file_upload'),
    path('bulk/', views.file_bulk_action, name='file_bulk_action'),
    path('trash/', views.trash_list, name='trash_list'),
    path('trash/empty/', views.trash_empty, name='trash_empty'),
    path('trash/<uuid:file_id>/restore/', views.trash_restore, name='trash_restore'),
    path('trash/<uuid:file_id>/delete/', views.trash_delete, name='trash_delete'),
    path('purge/', views.purge_queue, name='purge_queue'),
    path('purge/expired/', views.purge_expired, name='purge_expired'),
    path('purge/<uuid:file_id>/delete/', views.purge_file, name='purge_file'),
    path('folders/new/', views.folder_create, name='folder_create'),
    path('folders/<uuid:folder_id>/edit/', views.folder_edit, name='folder_edit'),
    path('folders/<uuid:folder_id>/delete/', views.folder_delete, name='folder_delete'),
    path('<uuid:file_id>/', views.file_detail, name='file_detail'),
    path('<uuid:file_id>/download/', views.file_download, name='file_download'),
    path('<uuid:file_id>/preview/', views.file_preview, name='file_preview'),
    path('<uuid:file_id>/edit/', views.file_edit, name='file_edit'),
    path('<uuid:file_id>/passphrase/', views.file_passphrase, name='file_passphrase'),
    path('<uuid:file_id>/trash/', views.file_trash, name='file_trash'),
]