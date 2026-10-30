PACKAGE=	tests

TESTSDIR=	${TESTSBASE}/sys/net80211

ATF_TESTS_C+=	rfkill_test

TEST_METADATA.rfkill_test+=	is_exclusive="true"
TEST_METADATA.rfkill_test+=	required_kmods="rfkill wlan wtap"
TEST_METADATA.rfkill_test+=	required_user="root"

.include <bsd.test.mk>
