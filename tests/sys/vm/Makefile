PACKAGE=	tests

TESTSDIR=	${TESTSBASE}/sys/vm

ATF_TESTS_C+=	madvise_fork_test \
		mlock_test \
		mmap_test \
		mname_test \
		mremap_test \
		page_fault_signal \
		shared_shadow_inval_test \
		vm_sysinfo_test

LIBADD.mname_test+=	util
LIBADD.mremap_test+=	pthread util

.if ${MACHINE_CPUARCH} == "aarch64"
ATF_TESTS_C+=	mmap_bti_test
.endif

BINDIR=		${TESTSDIR}
ATF_TESTS_SH+=	mmap_map_32bit_test
PROGS+=		mmap_map_32bit_helper

SUBDIR=		soxstack
TESTS_SUBDIRS+=	stack

SUBDIR_DEPEND_stack=soxstack

.include <bsd.test.mk>
