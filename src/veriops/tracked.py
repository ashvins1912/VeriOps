"""Bounded committed-blob inventory shared by supplementary analyzers."""
from .projects import revision,EXCLUDED
from .blob_reader import read_sources

def tracked(root,ref=None,select=None):
    ref=ref or revision(root)
    items,skipped=read_sources(root,ref,select or (lambda path:True),EXCLUDED)
    return ref,items,skipped
