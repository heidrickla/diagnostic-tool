# Command grants

Wire version 2 replaces receipt-relative command validity with an app-originated Ready anchor. Version 1 peers fail closed with the existing update-required response; neither side falls back to the old interpretation. Historical version 1 corpus files remain unchanged.

The relay first validates and retains an execution under its original deadline, then sends `execution_prepare` without a runnable body. Before replying with `execution_ready`, the app samples its monotonic run clock and binds a fresh `grant_id` to that execution and authenticated link. Duplicate prepares return the existing nonce and never renew its clock. Both `invoke` and `script_run` require the nonce in their version 2 schema.

After Ready, the relay rechecks the current target, console or saved script version and queues the body. The writer measures the original deadline after the socket becomes ready. The app adds that remaining validity, capped by the command's own limit, to its Ready anchor. Every deferred queue, console queue and helper start uses that one absolute deadline. A missing or mismatched nonce is refused before script-version observation or execution.

Ready precedes the relay's grant encoding. Therefore the app's anchor plus the validity remaining at encoding cannot extend the issuer's deadline. Successful buffering or flush delay only consumes authorization; receipt never renews it. The writer's five-second timeout is an availability limit, not the proof of authorization lifetime. A delayed successful flush is a regression witness on the paired relay, and a delayed actual app grant must reach no helper run.

The relay converts issuer wall expiry into its process-monotonic deadline once at admission. Its persisted retention clock has separate ownership and cannot extend a command after a wall-clock rollback. Default resend windows also use the monotonic clock. An issuer expiry within clock slack is capped to the command's maximum lifetime at admission.

The app's bounded anchor book belongs to one `LiveLink`, so reconnect drops old nonces. The relay retains the original execution deadline across reconnect and starts a fresh handshake only after the app reports that execution unknown. An admitted execution remains deduplicated by the existing execution table. A final acknowledgement retires its anchor. A prepare that never receives Ready expires and receives the same final acknowledgement, including a late Ready. Existing execution and final-reply owners retain outcomes without retaining runnable bodies or adding a second outcome cache.

Production activation requires the matching qualified application commit to be published, the relay's `WIRE_SOURCE` synchronized to that exact published commit, and the paired source and end-to-end gates to pass. Source qualification alone is not deployment evidence.
