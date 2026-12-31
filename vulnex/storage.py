"""Private artifacts are only served through authorized download views."""
from django.conf import settings
from django.core.files.storage import FileSystemStorage
from django.db import transaction


def protected_storage():
    return FileSystemStorage(location=settings.PROTECTED_MEDIA_ROOT)


def delete_file_with_row(sender, instance, **kwargs):
    """post_delete receiver: the row's file goes too, also on a cascade.

    It waits for the commit, so a rolled-back delete keeps its file.
    """
    file = instance.file
    if file:
        transaction.on_commit(lambda: file.storage.delete(file.name))
