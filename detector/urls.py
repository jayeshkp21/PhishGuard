from django.urls import path
from . import views

urlpatterns = [
    path('', views.home, name='home'),
    path("check/", views.check_url, name="check_url"),
    path("ip_check/", views.check_ip, name="ip_check"),
    path("tips/", views.tips_view, name="tips"),
    path("file_scan/", views.scan_file, name="file_scan"),
]
