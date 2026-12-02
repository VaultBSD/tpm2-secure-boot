PORTNAME=	tpm2-secure-boot
DISTVERSIONPREFIX=	v
DISTVERSION=	0.1.0
CATEGORIES=	security

MAINTAINER=	skynet.vasyl@gmail.com
COMMENT=	TPM2 GELI unlock kernel/loader patchset and UEFI Secure Boot tooling
WWW=		https://github.com/VaultBSD/tpm2-secure-boot

LICENSE=	BSD2CLAUSE
LICENSE_FILE=	${WRKSRC}/LICENSE

USES=		python:run shebangfix
USE_GITHUB=	yes
GH_ACCOUNT=	VaultBSD
GH_PROJECT=	tpm2-secure-boot
SHEBANG_FILES=	patch/script/setup_gkut2.py tools/make-secure-vars.py

NO_ARCH=	yes
NO_BUILD=	yes
SUB_FILES=	pkg-message

PLIST_FILES=	bin/tpm2-make-secure-vars
PORTDATA=	*
PORTDOCS=	*

OPTIONS_DEFINE=	DOCS

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/bin ${STAGEDIR}${DATADIR}/patch
	${INSTALL_SCRIPT} ${WRKSRC}/tools/make-secure-vars.py \
		${STAGEDIR}${PREFIX}/bin/tpm2-make-secure-vars
	(cd ${WRKSRC}/patch && ${COPYTREE_SHARE} . ${STAGEDIR}${DATADIR}/patch)
	${RM} -f ${STAGEDIR}${DATADIR}/patch/.gitignore

do-install-DOCS-on:
	${MKDIR} ${STAGEDIR}${DOCSDIR}
	${INSTALL_DATA} ${WRKSRC}/README.md ${STAGEDIR}${DOCSDIR}/README.md
	(cd ${WRKSRC}/docs && ${COPYTREE_SHARE} . ${STAGEDIR}${DOCSDIR})

.include <bsd.port.mk>
