from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.contrib.auth.views import PasswordChangeView
from django.contrib.messages.views import SuccessMessageMixin
from django.urls import reverse_lazy
from django.views.decorators.http import require_POST

from .forms import ProfileAvatarForm, UserUpdateForm
from .models import Profile

from django.db.models import Q
from django.core.paginator import Paginator

User = get_user_model()

# Create your views here.
@login_required
def home(request):
    return render(request, 'core/home.html')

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


@login_required
@require_POST
def profile_avatar_remove(request):
    profile, _ = Profile.objects.get_or_create(user=request.user)
    if profile.avatar:
        profile.avatar.delete(save=True)
        messages.success(request, 'Profile picture removed.')
    return redirect('profile_edit')

class CellarPasswordChangeView(SuccessMessageMixin, PasswordChangeView):
    template_name = 'registration/password_change_form.html'
    success_url = reverse_lazy('profile')
    success_message = 'Password updated.'
