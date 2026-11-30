# cmake -DPICOTOOL=<picotool> -DELF=<elf> -P fw-version.cmake
#
# Run after each link: seals the image with a hash the bootrom checks, and a
# version from the build time (major.minor = unixtime >> 16 . unixtime & 0xffff).
# Between the A/B partitions, the bootrom normally boots the newer version, so
# every build is newer than whatever is already on the device.

string(TIMESTAMP t "%s" UTC)
math(EXPR major "${t} >> 16")
math(EXPR minor "${t} & 65535")

execute_process(COMMAND ${PICOTOOL} seal --quiet --hash ${ELF} ${ELF}
			--major ${major} --minor ${minor}
		RESULT_VARIABLE r)
if (r)
	message(FATAL_ERROR "picotool seal of ${ELF} failed: ${r}")
endif()
message(STATUS "${ELF}: version ${major}.${minor} (${t})")
