from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render

from .forms import ProfileForm

User = get_user_model()

# Create your views here.
@login_required
def home(request):
    return render(request, 'core/home.html')

@login_required
def my_profile(request):
    return redirect('user_profile', username=request.user.username)


@login_required
def user_profile(request, username=None):
    if username is None:
        profile_user = request.user
    else:
        profile_user = get_object_or_404(User, username=username)

    context = {
        'profile_user': profile_user,
        'is_own_profile': profile_user == request.user,
    }
    return render(request, 'core/user_profile.html', context)


@login_required
def profile_edit(request):
    if request.method == 'POST':
        form = ProfileForm(request.POST, instance=request.user)
        if form.is_valid():
            form.save()
            messages.success(request, 'Profile updated.')
            return redirect('profile')
    else:
        form = ProfileForm(instance=request.user)

    return render(request, 'core/profile_edit.html', {'form': form})
