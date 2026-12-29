PKCS#11 / SmartCard options
```````````````````````````

--pkcs11-cert-private args
  Set if access to certificate object should be performed after login.
  Every provider has its own setting.

  Valid syntaxes:
  ::

     pkcs11-cert-private 0
     pkcs11-cert-private 1

--pkcs11-id name
  Specify the serialized certificate id to be used. The id can be gotten
  by the standalone ``--show-pkcs11-ids`` option. See also the description
  of ``--pkcs11-providers`` option.

--pkcs11-id-management
  Acquire PKCS#11 id from management interface. In this case a
  :code:`NEED-STR 'pkcs11-id-request'` real-time message will be triggered,
  application may use pkcs11-id-count command to retrieve available number of
  certificates, and pkcs11-id-get command to retrieve certificate id and
  certificate body.
  See also the description of ``--pkcs11-providers`` option.

--pkcs11-pin-cache seconds
  Specify how many seconds the PIN can be cached, the default is until the
  token is removed.

--pkcs11-private-mode mode
  Specify which method to use in order to perform private key operations.
  A different mode can be specified for each provider. Mode is encoded as
  hex number, and can be a mask one of the following:

  :code:`0` (default)   Try to determine automatically.

  :code:`1`             Use sign.

  :code:`2`             Use sign recover.

  :code:`4`             Use decrypt.

  :code:`8`             Use unwrap.

--pkcs11-protected-authentication args
  Use PKCS#11 protected authentication path, useful for biometric and
  external keypad devices. Every provider has its own setting.

  Valid syntaxes:
  ::

     pkcs11-protected-authentication 0
     pkcs11-protected-authentication 1

--pkcs11-providers providers
  Specify an RSA Security Inc. PKCS #11 Cryptographic Token Interface
  (Cryptoki) providers to load. A space-separated list of one or more
  provider library names may be specified. This option along with ``--pkcs11-id``
  or ``pkcs11-id-management`` can be used instead of
  ``--cert`` and ``--key`` or ``--pkcs12``.

  If p11-kit is present on the system and was enabled during build, its
  :code:`p11-kit-proxy.so` module will be loaded by default if either
  the ``--pkcs11-id`` or ``--pkcs11-id-management`` options is present without
  ``--pkcs11-providers``. If default loading is not enabled in the build and
  no providers are specified, the former options will be ignored.

--show-pkcs11-ids args
  (Standalone) Show PKCS#11 token object list.

  Valid syntax:
  ::

     show-pkcs11 [provider] [cert_private]

  Specify ``cert_private`` as :code:`1` if certificates are stored as
  private objects.

  If *p11-kit* is present on the system, the ``provider`` argument is
  optional; if omitted the default :code:`p11-kit-proxy.so` module will be
  queried.

  ``--verb`` option can be used BEFORE this option to produce debugging
  information.

--pkcs11-pin file
  Read the PKCS#11 token PIN from the first line of ``file`` when the
  token requests authentication. Use ``--pkcs11-pin-lock`` to protect
  against repeated automatic attempts across process restarts.
  Both options are available on Linux with the OpenSSL external key
  provider. Omit both options to use the usual PIN prompt.
  The special value ``stdin`` also uses the prompt and must not be combined
  with a lock. See also ``--pkcs11-pin-cache``.

  The file contains the PIN in plain text. Restrict access to the OpenVPN
  user (for example, mode 0600). With ``--daemon`` and no ``--cd``, the PIN
  file path must be absolute because OpenVPN can change its working
  directory to ``/`` before reading the PIN. The file must remain readable
  after any privilege drop or chroot.

  If the token rejects the file PIN and requests another attempt, OpenVPN
  exits to avoid locking the token. Check the PIN before restarting.
  The file PIN is used only for the selected PKCS#11 identity. Management
  identity enumeration does not submit it to other tokens. Private
  certificates that require login may be absent from that listing.

  On read-only systems without a writable directory, omit the lock option::

      pkcs11-pin /etc/openvpn/client.pin

  **Warning:** Without a lock, concurrent clients or automatic restarts
  can exhaust the token's retry limit. If a writable runtime directory
  is available, a lock there can protect against retries until reboot.

--pkcs11-pin-lock file
  Optionally create a lock for automatic PIN attempts. This requires a
  PKCS#11 provider and ``--pkcs11-pin`` with a file other than ``stdin``.

  Use an absolute path in a trusted, existing directory on persistent
  local storage. For example::

      pkcs11-pin /etc/openvpn/client.pin
      pkcs11-pin-lock /var/lib/openvpn/client.pin-rejected

  All clients using the same token PIN must share the same lock path.
  Keep the directory private and readable, writable and searchable by
  OpenVPN. The path must resolve to the same location after any privilege
  drop or chroot. The filesystem must support exclusive creation and
  synchronization of files and directories.

  Before the first PIN submission, OpenVPN exclusively creates an empty
  file (mode 0600) and synchronizes it and its parent directory. If the
  same token needs another login before signing, OpenVPN reuses the lock
  only after confirming the preceding login. An existing entry at the lock
  path or a failure to persist the lock stops the attempt.
  OpenVPN removes the lock after a successful signature with that token.
  A crash or disconnection before signing can leave a lock even if the
  PIN was valid, particularly with ``--pkcs11-cert-private``.

  To recover, stop all clients sharing the lock, verify the PIN and the
  token's remaining attempts, then remove the lock manually and start
  one client. Do not remove the lock automatically at boot. This option
  cannot prevent attempts from programs that do not use the same lock.
