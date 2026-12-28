"""Modules the cold start functions import, with sleeps that fix how long each
takes to import. products/test_cold_start.py looks for their spans.

skipped_child, lazy_cold and lazy_warm are symlinks to child: the same code, but
separate modules, since Python runs a module only the first time it's imported
and the tests find each span by its module's name."""
