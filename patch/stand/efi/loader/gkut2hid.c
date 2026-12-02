#include "gkut2hid.h"
#include "gkut2util.h"

#include <efilib.h>
#include <stdio.h>
#include <string.h>

/* Locate the FIDO HID interface and its interrupt endpoints. We identify a
 * FIDO device by the HID report-descriptor usage page 0xF1D0 (Usage Page
 * (FIDO Usage Page)), encoded as the short item 0x06 0xD0 0xF1. */

static EFI_STATUS hid_get_report_desc(EFI_USB_IO_PROTOCOL *io, UINT8 ifnum,
                                      UINT8 *buf, UINTN *len) {
    EFI_USB_DEVICE_REQUEST req = {
        .RequestType = 0x81,   /* IN, standard, interface */
        .Request = 0x06,       /* GET_DESCRIPTOR */
        .Value = 0x2200,       /* report descriptor (0x22), index 0 */
        .Index = ifnum,
        .Length = (UINT16)*len,
    };
    UINT32 status = 0;
    memset(buf, 0, *len);
    return io->UsbControlTransfer(io, &req, EfiUsbDataIn, 1000, buf, *len,
                                  &status);
}

static int hid_is_fido(EFI_USB_IO_PROTOCOL *io, UINT8 *ifnum_out,
                       UINT8 *ep_in, UINT8 *ep_out,
                       int *n_hid, int *n_usage) {
    EFI_USB_INTERFACE_DESCRIPTOR ifd;
    if (EFI_ERROR(io->UsbGetInterfaceDescriptor(io, &ifd)))
        return 0;
    if (ifd.InterfaceClass != 0x03)   /* HID */
        return 0;
    (*n_hid)++;

    UINT8 desc[512];
    UINTN dlen = sizeof(desc);
    /* OVMF reports the short transfer as EFI_DEVICE_ERROR even though the
     * report descriptor was delivered, so scan the buffer regardless. */
    hid_get_report_desc(io, ifd.InterfaceNumber, desc, &dlen);
    int fido = 0;
    for (UINTN i = 0; i + 2 < dlen; i++) {
        if (desc[i] == 0x06 && desc[i+1] == 0xD0 && desc[i+2] == 0xF1) {
            fido = 1;
            break;
        }
    }
    if (!fido)
        return 0;
    (*n_usage)++;

    int got_in = 0, got_out = 0;
    for (UINT8 e = 0; e < ifd.NumEndpoints; e++) {
        EFI_USB_ENDPOINT_DESCRIPTOR ep;
        if (EFI_ERROR(io->UsbGetEndpointDescriptor(io, e, &ep)))
            continue;
        if ((ep.Attributes & 0x03) != 0x03)   /* interrupt */
            continue;
        if (ep.EndpointAddress & 0x80) {
            *ep_in = ep.EndpointAddress;
            got_in = 1;
        } else {
            *ep_out = ep.EndpointAddress;
            got_out = 1;
        }
    }
    if (!got_in || !got_out)
        return 0;
    *ifnum_out = ifd.InterfaceNumber;
    return 1;
}

EFI_STATUS gkut2_hid_find(GKUT2_HID *hid) {
    EFI_GUID guid = EFI_USB_IO_PROTOCOL_GUID;
    EFI_HANDLE *handles = NULL;
    UINTN n = 0;
    EFI_STATUS st = BS->LocateHandleBuffer(ByProtocol, &guid, NULL, &n, &handles);
    if (EFI_ERROR(st))
        return st;

    EFI_STATUS found = EFI_NOT_FOUND;
    int n_hid = 0, n_usage = 0;
    for (UINTN i = 0; i < n; i++) {
        EFI_USB_IO_PROTOCOL *io = NULL;
        if (EFI_ERROR(BS->HandleProtocol(handles[i], &guid, (VOID **)&io)))
            continue;
        UINT8 ifnum, ep_in, ep_out;
        if (hid_is_fido(io, &ifnum, &ep_in, &ep_out, &n_hid, &n_usage)) {
            hid->io = io;
            hid->ep_in = ep_in;
            hid->ep_out = ep_out;
            hid->cid = GKUT2_HID_BROADCAST_CID;
            hid->present = 1;
            found = EFI_SUCCESS;
            printf("FIDO2: HID iface %u, endpoints in 0x%02x out 0x%02x\n",
                   ifnum, ep_in, ep_out);
            break;
        }
    }
    BS->FreePool(handles);
    if (found != EFI_SUCCESS)
        printf("FIDO2: %u USB interfaces, %d HID, %d FIDO HID\n",
               (unsigned)n, n_hid, n_usage);
    return found;
}

static EFI_STATUS hid_send_report(GKUT2_HID *hid, const UINT8 *report) {
    UINT8 buf[GKUT2_HID_REPORT_SIZE];
    memcpy(buf, report, GKUT2_HID_REPORT_SIZE);
    UINTN len = GKUT2_HID_REPORT_SIZE;
    UINT32 status = 0;
    EFI_STATUS st = hid->io->UsbSyncInterruptTransfer(hid->io, hid->ep_out, buf,
                                                      &len, 1000, &status);
    if (EFI_ERROR(st))
        printf("FIDO2: out ep 0x%02x st=%lu usb=%lx len=%lu\n", hid->ep_out,
               (unsigned long)st, (unsigned long)status, (unsigned long)len);
    return st;
}

static EFI_STATUS hid_recv_report(GKUT2_HID *hid, UINT8 *report, UINTN timeout_ms) {
    UINTN len = GKUT2_HID_REPORT_SIZE;
    UINT32 status = 0;
    EFI_STATUS st = hid->io->UsbSyncInterruptTransfer(hid->io, hid->ep_in, report,
                                                      &len, timeout_ms, &status);
    if (EFI_ERROR(st))
        printf("FIDO2: in ep 0x%02x st=%lu usb=%lx len=%lu\n", hid->ep_in,
               (unsigned long)st, (unsigned long)status, (unsigned long)len);
    if (EFI_ERROR(st))
        return st;
    if (len != GKUT2_HID_REPORT_SIZE) {
        printf("FIDO2: short report len=%lu\n", (unsigned long)len);
        return EFI_DEVICE_ERROR;
    }
    return EFI_SUCCESS;
}

static void put_cid(UINT8 *p, UINT32 cid) {
    p[0] = (UINT8)(cid >> 24);
    p[1] = (UINT8)(cid >> 16);
    p[2] = (UINT8)(cid >> 8);
    p[3] = (UINT8)cid;
}

static UINT32 get_cid(const UINT8 *p) {
    return ((UINT32)p[0] << 24) | ((UINT32)p[1] << 16) |
           ((UINT32)p[2] << 8) | (UINT32)p[3];
}

/* Send one framed message (cmd + payload). */
static EFI_STATUS hid_send_msg(GKUT2_HID *hid, UINT32 cid, UINT8 cmd,
                               const UINT8 *payload, UINTN payload_len) {
    UINT8 report[GKUT2_HID_REPORT_SIZE];
    UINTN sent = 0;
    UINT8 seq = 0;
    int first = 1;
    while (sent < payload_len || first) {
        memset(report, 0, sizeof(report));
        put_cid(report, cid);
        UINTN chunk;
        if (first) {
            report[4] = cmd | 0x80;
            report[5] = (UINT8)(payload_len >> 8);
            report[6] = (UINT8)payload_len;
            chunk = GKUT2_HID_REPORT_SIZE - 7;
            if (chunk > payload_len - sent)
                chunk = payload_len - sent;
            if (chunk)
                memcpy(report + 7, payload + sent, chunk);
            first = 0;
        } else {
            report[4] = seq++;
            chunk = GKUT2_HID_REPORT_SIZE - 5;
            if (chunk > payload_len - sent)
                chunk = payload_len - sent;
            memcpy(report + 5, payload + sent, chunk);
        }
        EFI_STATUS st = hid_send_report(hid, report);
        if (EFI_ERROR(st))
            return st;
        sent += chunk;
    }
    return EFI_SUCCESS;
}

/* Receive one framed message, reassembled into resp (incl. leading status). */
static EFI_STATUS hid_recv_msg(GKUT2_HID *hid, UINT32 cid, UINT8 *resp,
                               UINTN resp_max, UINTN *resp_len, UINTN timeout_ms) {
    UINT8 report[GKUT2_HID_REPORT_SIZE];
    UINTN total = 0, got = 0;
    UINT8 expect_seq = 0;
    int first = 1;

    /* Wait for the initial packet. The authenticator may send keepalives
     * (0xBB) while waiting for a touch; skip them and stray CIDs. */
    for (;;) {
        EFI_STATUS st = hid_recv_report(hid, report, timeout_ms);
        if (EFI_ERROR(st))
            return st;
        if (get_cid(report) != cid)
            continue;
        UINT8 cmd = report[4] & 0x7F;
        if (cmd == 0x3B)        /* CTAPHID_KEEPALIVE */
            continue;
        if (cmd == 0x3F)        /* CTAPHID_ERROR */
            return EFI_DEVICE_ERROR;
        break;
    }
    for (;;) {
        if (get_cid(report) != cid)
            return EFI_DEVICE_ERROR;
        if (first) {
            if ((report[4] & 0x80) == 0)
                return EFI_DEVICE_ERROR;
            total = ((UINTN)report[5] << 8) | report[6];
            if (total > resp_max)
                return EFI_BUFFER_TOO_SMALL;
            UINTN chunk = GKUT2_HID_REPORT_SIZE - 7;
            if (chunk > total)
                chunk = total;
            memcpy(resp, report + 7, chunk);
            got = chunk;
            first = 0;
            if (got >= total)
                break;
        } else {
            if (report[4] != expect_seq++)
                return EFI_DEVICE_ERROR;
            UINTN chunk = GKUT2_HID_REPORT_SIZE - 5;
            if (chunk > total - got)
                chunk = total - got;
            memcpy(resp + got, report + 5, chunk);
            got += chunk;
            if (got >= total)
                break;
        }
        EFI_STATUS st = hid_recv_report(hid, report, 1000);
        if (EFI_ERROR(st))
            return st;
    }
    *resp_len = total;
    return EFI_SUCCESS;
}

EFI_STATUS gkut2_hid_init(GKUT2_HID *hid) {
    UINT8 nonce[8];
    EFI_STATUS st = gkut2_random_bytes(nonce, sizeof(nonce));
    if (EFI_ERROR(st))
        return st;
    st = hid_send_msg(hid, GKUT2_HID_BROADCAST_CID, CTAP_CMD_INIT, nonce, sizeof(nonce));
    if (EFI_ERROR(st)) {
        printf("FIDO2: init send failed st=%lu\n", (unsigned long)st);
        return st;
    }
    UINT8 resp[64];
    UINTN rlen = 0;
    st = hid_recv_msg(hid, GKUT2_HID_BROADCAST_CID, resp, sizeof(resp), &rlen, 2000);
    if (EFI_ERROR(st)) {
        printf("FIDO2: init recv failed st=%lu\n", (unsigned long)st);
        return st;
    }
    printf("FIDO2: security key ready\n");
    if (rlen < 17 || memcmp(resp, nonce, 8) != 0) {
        printf("FIDO2: init nonce mismatch\n");
        return EFI_DEVICE_ERROR;
    }
    hid->cid = get_cid(resp + 8);
    return EFI_SUCCESS;
}

EFI_STATUS gkut2_hid_xfer(GKUT2_HID *hid, UINT8 cmd, const UINT8 *payload,
                          UINTN payload_len, UINT8 *resp, UINTN resp_max,
                          UINTN *resp_len) {
    /* payload[0] is the CTAP2 command byte for CBOR transfers. */
    EFI_STATUS st = hid_send_msg(hid, hid->cid, cmd, payload, payload_len);
    if (EFI_ERROR(st))
        return st;
    /* User presence (touch) can take many seconds. */
    return hid_recv_msg(hid, hid->cid, resp, resp_max, resp_len, 30000);
}