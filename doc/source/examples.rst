Examples
========

Decrypt
-------

.. literalinclude:: examples/decrypt.py

Encrypt
-------

.. literalinclude:: examples/encrypt.py


Sign
----

.. literalinclude:: examples/sign.py

Sign-Binary
-----------

.. literalinclude:: examples/sign_binary.py


Verify
------

.. literalinclude:: examples/verify.py


Read verified reference data
----------------------------

Use :meth:`xmlsec.SignatureContext.verify_and_get_references` when the
application needs the exact bytes that libxmlsec passed to the digest
algorithm. The method verifies the signature and returns one byte string per
direct reference in ``SignedInfo``, in document order. It raises an exception
if verification fails. References inside a ``Manifest`` are excluded.

The context buffers all transformed reference data before the signature is
validated. Memory use grows with the total size of that data, even for an
invalid signature. Before verification, limit input sizes and reference
counts and restrict the allowed reference URIs and transforms.

This example expects a single reference to the whole document with an
enveloped signature. It reads the data from the verified bytes. Other
transforms can produce binary data, so only parse a result as XML when
the application expects XML.

.. literalinclude:: examples/verify_references.py

Each result is a copy that remains valid after the context is destroyed.
Use :meth:`xmlsec.SignatureContext.verify` if you only need to check the
signature and want to avoid buffering the reference data.


Verify-Binary
-------------

.. literalinclude:: examples/verify_binary.py
