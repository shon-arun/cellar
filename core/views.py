from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.contrib.auth.views import PasswordChangeView
from django.contrib.messages.views import SuccessMessageMixin
from django.urls import reverse_lazy
from django.core.exceptions import PermissionDenied
from django.template.defaultfilters import filesizeformat

from .audit import log_event
from .forms import ProfileAvatarForm, UserUpdateForm
from .models import AuditAction, AuditLog, Profile

from vault.models import Visibility
from vault.views import get_visible_files_queryset

from django.db.models import Count, Q, Sum
from django.core.paginator import Paginator

User = get_user_model()

# Create your views here.
AUDIT_LOGS_PER_PAGE = 25
ALERT_AUDIT_ACTIONS = frozenset({
    AuditAction.AUTH_LOGIN_FAILED,
    AuditAction.AUTH_ACCESS_DENIED,
    AuditAction.VAULT_ACCESS_DENIED,
    AuditAction.VAULT_FILE_UNLOCK_FAILED,
})
RECENT_FILES_LIMIT = 6

@login_required
def home(request):
    visible_files = get_visible_files_queryset(request.user)
    stats = visible_files.aggregate(
        total_files=Count('id'),
        private_count=Count('id', filter=Q(visibility=Visibility.PRIVATE)),
        shared_count=Count('id', filter=Q(visibility=Visibility.SHARED)),
        total_size=Sum('size_bytes'),
    )
    recent_files = (
        visible_files
        .select_related('owner', 'folder')
        .prefetch_related('tags')
        .order_by('-created_at')[:RECENT_FILES_LIMIT]
    )

    context = {
        'total_files': stats['total_files'] or 0,
        'private_count': stats['private_count'] or 0,
        'shared_count': stats['shared_count'] or 0,
        'total_size': stats['total_size'] or 0,
        'recent_files': recent_files,
    }
    return render(request, 'core/home.html', context)

USERS_PER_PAGE = 12

@login_required
def user_list(request):
    query = request.GET.get('q', '').strip()
    members = (
        User.objects.filter(is_active=True)
        .select_related('profile')
        .order_by('username')
    )

    if query:
        members = members.filter(
            Q(username__icontains=query)
            | Q(first_name__icontains=query)
            | Q(last_name__icontains=query)
        )

    paginator = Paginator(members, USERS_PER_PAGE)
    page_obj = paginator.get_page(request.GET.get('page'))
    page_range = list(
        paginator.get_elided_page_range(page_obj.number, on_each_side=1, on_ends=1)
    )

    context = {
        'page_obj': page_obj,
        'page_range': page_range,
        'query': query,
    }
    return render(request, 'core/user_list.html', context)

@login_required
def user_profile(request, username=None):
    if username is None:
        profile_user = request.user
    else:
        profile_user = get_object_or_404(
            User.objects.select_related('profile'),
            username=username,
        )

    context = {
        'profile_user': profile_user,
        'is_own_profile': profile_user == request.user,
    }
    return render(request, 'core/user_profile.html', context)


@login_required
def profile_edit(request):
    profile, _ = Profile.objects.get_or_create(user=request.user)

    if request.method == 'POST':
        old_avatar_name = profile.avatar.name
        user_form = UserUpdateForm(request.POST, instance=request.user)
        avatar_form = ProfileAvatarForm(request.POST, request.FILES, instance=profile)

        if user_form.is_valid() and avatar_form.is_valid():
            user_form.save()

            if 'avatar' in request.FILES:
                avatar_form.save()
                if old_avatar_name and old_avatar_name != profile.avatar.name:
                    profile.avatar.storage.delete(old_avatar_name)
            elif avatar_form.cleaned_data.get('remove_avatar') and old_avatar_name:
                profile.avatar.delete(save=True)

            messages.success(request, 'Profile updated.')
            return redirect('profile')
    else:
        user_form = UserUpdateForm(instance=request.user)
        avatar_form = ProfileAvatarForm(instance=profile)

    context = {
        'user_form': user_form,
        'avatar_form': avatar_form,
        'profile': profile,
    }
    return render(request, 'core/profile_edit.html', context)


class CellarPasswordChangeView(SuccessMessageMixin, PasswordChangeView):
    template_name = 'registration/password_change_form.html'
    success_url = reverse_lazy('profile')
    success_message = 'Password updated.'

    def form_valid(self, form):
        response = super().form_valid(form)
        log_event(
            AuditAction.AUTH_PASSWORD_CHANGED,
            request=self.request,
            actor=self.request.user,
        )
        return response

def _format_audit_details(details: dict) -> list[tuple[str, str]]:
    if not isinstance(details, dict):
        return []

    pairs = []
    for key, value in details.items():
        if value is None or value == '' or value == []:
            continue
        label = str(key).replace('_', ' ')
        if key == 'size_bytes' and isinstance(value, int):
            formatted = filesizeformat(value)
            label = 'size'
        elif isinstance(value, list):
            formatted = ', '.join(str(item) for item in value)
        else:
            formatted = str(value)
        pairs.append((label, formatted))
    return pairs


@login_required
def audit_log(request):
    if not request.user.is_superuser:
        log_event(
            AuditAction.AUTH_ACCESS_DENIED,
            request=request,
            target_type='audit_log',
            target_name='/audit/',
            details={'path': request.path, 'method': request.method},
        )
        raise PermissionDenied('Superuser access is required to view the audit log.')

    query = request.GET.get('q', '').strip()
    category = request.GET.get('category', 'all').strip().lower()
    if category not in ('all', 'vault', 'auth', 'alerts'):
        category = 'all'

    action = request.GET.get('action', '').strip()
    if action not in AuditAction.values:
        action = ''

    logs = AuditLog.objects.select_related('actor').order_by('-created_at')

    if category == 'vault':
        logs = logs.filter(action__startswith='vault.')
    elif category == 'auth':
        logs = logs.filter(action__startswith='auth.')
    elif category == 'alerts':
        logs = logs.filter(action__in=ALERT_AUDIT_ACTIONS)

    if action:
        logs = logs.filter(action=action)

    if query:
        logs = logs.filter(
            Q(actor_username__icontains=query)
            | Q(target_name__icontains=query)
            | Q(target_id__icontains=query)
            | Q(ip_address__icontains=query)
        )

    paginator = Paginator(logs, AUDIT_LOGS_PER_PAGE)
    page_obj = paginator.get_page(request.GET.get('page'))
    page_range = list(
        paginator.get_elided_page_range(page_obj.number, on_each_side=1, on_ends=1)
    )

    for entry in page_obj.object_list:
        entry.detail_pairs = _format_audit_details(entry.details)
        entry.is_alert = entry.action in ALERT_AUDIT_ACTIONS

    context = {
        'page_obj': page_obj,
        'page_range': page_range,
        'query': query,
        'category': category,
        'action': action,
        'action_choices': AuditAction.choices,
    }
    return render(request, 'core/audit_log.html', context)
