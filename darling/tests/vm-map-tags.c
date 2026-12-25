// Copyright (C) 2026 Lubos Dolezel
//
// mach_vm_map() of a memory entry with every memory tag (VM_MAKE_TAG). See vm-map-tags.md.
#include <mach/mach.h>
#include <TargetConditionals.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if TARGET_OS_IPHONE
// The iOS SDK's mach_vm.h only says that it is unsupported; the simulator's system library has the calls.
kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t *, mach_vm_size_t, int);
kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
kern_return_t mach_vm_write(vm_map_t, mach_vm_address_t, vm_offset_t, mach_msg_type_number_t);
kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int, mem_entry_name_port_t,
	memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t, vm_inherit_t);
#else
#include <mach/mach_vm.h>
#endif

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { if (++failures <= 20) { printf("FAIL: " __VA_ARGS__); printf("\n"); } } } while (0)

enum { SIZE = 0x8800, MAPPED = 0x9000, LIVE = 4 };

static mach_port_t make_entry(mach_vm_address_t *source)
{
	mach_port_t entry = MACH_PORT_NULL;
	memory_object_size_t size = MAPPED;
	*source = 0;
	if (mach_vm_allocate(mach_task_self(), source, MAPPED, VM_FLAGS_ANYWHERE) != KERN_SUCCESS)
		return MACH_PORT_NULL;
	if (mach_make_memory_entry_64(mach_task_self(), &size, *source, VM_PROT_READ | VM_PROT_WRITE, &entry, MACH_PORT_NULL) != KERN_SUCCESS)
		return MACH_PORT_NULL;
	return entry;
}

static kern_return_t map(mach_port_t entry, int tag, mach_vm_address_t *address)
{
	*address = 0;
	return mach_vm_map(mach_task_self(), address, SIZE, 0, VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR | VM_MAKE_TAG(tag),
		entry, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_SHARE);
}

// A mapping with any tag is shared, writable, leaves the caller's right to the entry alone and can be freed.
static void one_tag(int tag)
{
	mach_vm_address_t source, address;
	mach_port_t entry = make_entry(&source);
	if (entry == MACH_PORT_NULL) {
		CHECK(0, "tag %d: no memory entry", tag);
		return;
	}
	kern_return_t kr = map(entry, tag, &address);
	CHECK(kr == KERN_SUCCESS, "tag %d: map: %d", tag, kr);
	if (kr == KERN_SUCCESS) {
		// written by the kernel, so that a read-only mapping is an error and not a crash
		uint32_t value = 0x5a000000u + (uint32_t)tag;
		kr = mach_vm_write(mach_task_self(), address, (vm_offset_t)&value, sizeof(value));
		CHECK(kr == KERN_SUCCESS, "tag %d: the mapping is not writable: %d", tag, kr);
		CHECK(*(volatile uint32_t *)source == value, "tag %d: the mapping is not shared", tag);
		kr = mach_vm_deallocate(mach_task_self(), address, MAPPED);
		CHECK(kr == KERN_SUCCESS, "tag %d: free: %d", tag, kr);
	}
	mach_port_urefs_t refs = 0;
	kr = mach_port_get_refs(mach_task_self(), entry, MACH_PORT_RIGHT_SEND, &refs);
	CHECK(kr == KERN_SUCCESS && refs == 1, "tag %d: %u send rights left, error %d", tag, refs, kr);
	mach_port_deallocate(mach_task_self(), entry);
	mach_vm_deallocate(mach_task_self(), source, MAPPED);
}

// Mapping and freeing goes on working: more rounds than a program can have mappings of memory entries at a time.
// Memory of other sizes comes and goes in between, so that addresses are used again in different ways.
static void many(int tag, int rounds)
{
	mach_vm_address_t source, live[LIVE] = {0}, other = 0;
	mach_port_t entry = make_entry(&source);
	int bad = 0;
	for (int i = 0; i < rounds && bad < 3; i++) {
		int slot = i % LIVE;
		if (live[slot]) {
			kern_return_t kr = mach_vm_deallocate(mach_task_self(), live[slot], MAPPED);
			CHECK(kr == KERN_SUCCESS, "tag %d, round %d: free: %d", tag, i, kr);
			bad += kr != KERN_SUCCESS;
			live[slot] = 0;
		}
		if (other)
			mach_vm_deallocate(mach_task_self(), other, 0xb000);
		other = 0;
		kern_return_t kr = map(entry, tag, &live[slot]);
		CHECK(kr == KERN_SUCCESS, "tag %d, round %d: map: %d", tag, i, kr);
		if (kr != KERN_SUCCESS) {
			live[slot] = 0;
			bad++;
		}
		if (i % 3 == 0)
			mach_vm_allocate(mach_task_self(), &other, 0xb000, VM_FLAGS_ANYWHERE);
	}
	for (int i = 0; i < LIVE; i++)
		if (live[i])
			mach_vm_deallocate(mach_task_self(), live[i], MAPPED);
	mach_port_deallocate(mach_task_self(), entry);
	mach_vm_deallocate(mach_task_self(), source, MAPPED);
}

int main(int argc, char **argv)
{
	int rounds = argc > 1 ? atoi(argv[1]) : 6000;
	setvbuf(stdout, NULL, _IOLBF, 0);
	for (int tag = 0; tag < 256; tag++)
		one_tag(tag);
	printf("every tag: %d failures\n", failures);
	many(0, rounds);
	many(51, rounds);
	printf("failures %d\n", failures);
	return failures != 0;
}
