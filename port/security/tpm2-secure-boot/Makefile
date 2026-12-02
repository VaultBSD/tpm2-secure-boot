PORTNAME=	tpm2-secure-boot
DISTVERSIONPREFIX=	v
DISTVERSION=	0.0.2
CATEGORIES=	security

MAINTAINER=	skynet.vasyl@gmail.com
COMMENT=	TPM2/FIDO2 GELI unlock kernel/loader patchset and UEFI Secure Boot tooling
WWW=		https://github.com/VaultBSD/tpm2-secure-boot

LICENSE=	BSD2CLAUSE BSD4CLAUSE
LICENSE_COMB=	multi
LICENSE_FILE_BSD2CLAUSE=	${WRKSRC}/LICENSE

USES=		python:run shebangfix
USE_GITHUB=	yes
GH_ACCOUNT=	VaultBSD
GH_PROJECT=	tpm2-secure-boot
SHEBANG_FILES=	patch/script/setup_gkut2.py tools/make-secure-vars.py

PLIST_FILES=	bin/tpm2-make-secure-vars \
		sbin/gkut2-setup
PORTDATA=	*
PORTDOCS=	*

OPTIONS_DEFINE=		DOCS FIDO2
OPTIONS_DEFAULT=	FIDO2
OPTIONS_SUB=		yes

FIDO2_DESC=		Build FIDO2 provisioning helper (requires libfido2)
FIDO2_USES=		localbase ssl
FIDO2_LIB_DEPENDS=	libfido2.so:security/libfido2
FIDO2_PLIST_FILES=	sbin/gkut2-fido2-provision
FIDO2_VARS_OFF=		NO_ARCH=yes

SUB_FILES=	pkg-message

do-build:
	@${DO_NADA}

do-build-FIDO2-on:
	${CC} ${CFLAGS} ${CPPFLAGS} -I${OPENSSLINC} \
		${WRKSRC}/patch/script/gkut2-fido2-provision.c \
		-o ${WRKDIR}/gkut2-fido2-provision \
		${LDFLAGS} -L${OPENSSLLIB} -lfido2 -lcrypto

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/bin ${STAGEDIR}${PREFIX}/sbin \
		${STAGEDIR}${DATADIR}/patch
	${INSTALL_SCRIPT} ${WRKSRC}/tools/make-secure-vars.py \
		${STAGEDIR}${PREFIX}/bin/tpm2-make-secure-vars
	${INSTALL_SCRIPT} ${WRKSRC}/patch/script/setup_gkut2.py \
		${STAGEDIR}${PREFIX}/sbin/gkut2-setup
	(cd ${WRKSRC}/patch && ${COPYTREE_SHARE} . ${STAGEDIR}${DATADIR}/patch)
	${RM} -f ${STAGEDIR}${DATADIR}/patch/.gitignore

do-install-FIDO2-on:
	${INSTALL_PROGRAM} ${WRKDIR}/gkut2-fido2-provision \
		${STAGEDIR}${PREFIX}/sbin/gkut2-fido2-provision

do-install-DOCS-on:
	${MKDIR} ${STAGEDIR}${DOCSDIR}
	${INSTALL_DATA} ${WRKSRC}/README.md ${STAGEDIR}${DOCSDIR}/README.md
	(cd ${WRKSRC}/docs && ${COPYTREE_SHARE} . ${STAGEDIR}${DOCSDIR})

.include <bsd.port.mk>
