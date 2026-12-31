# Deadlines of mach eventlink waits

Build `eventlink-deadline.c` for the guest architecture and run it under Darling. It takes about one second.

An arm64 guest counts mach time in ticks of 125/3 ns, the server in nanoseconds. `emulation/xsim/eventlink.c` must
convert the deadline before it sends it. Without that, a deadline lies long in the past for the server and each wait
returns `KERN_OPERATION_TIMED_OUT` at once. iOS asks an audio plug-in in another process for sound this way, so
every such request failed with `kAudioUnitErr_RenderTimeout` (-66745) and speech gave no sound on arm64.
