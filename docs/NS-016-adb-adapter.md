# NS-016 authorized ADB adapter boundary
The adapter is not an ADB transport. No USB connection, shell, pairing, root or device modification is implemented.
A future transport must independently verify session authorization, serial, canonical path, file size and metadata. A caller-provided flag is not proof.
The adapter rejects scope mismatch and uses the shared exact-length SHA-256 readback copy engine. Metadata stability is not proof of source immutability. Test only authorized laboratory devices.
