#include "gkut2hid.h"
#include "gkut2util.h"

#include <efilib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

extern time_t getsecs(void);

/* Locate FIDO HID interfaces and interrupt endpoints by parsing the HID
 * report descriptor items for Global Usage Page == 0xF1D0 (FIDO Alliance). */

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

static int report_desc_has_fido_usage(const UINT8 *desc, UINTN dlen) {
    UINTN i = 0;
    while (i < dlen) {
        UINT8 b0 = desc[i];
        if (b0 == 0) {
            break;
        }
        /* Long item (0xFE): 1 byte prefix + 1 byte len + 1 byte tag + data */
        if (b0 == 0xFE) {
            if (i + 1 >= dlen) {
                break;
            }
            UINTN item_len = 3 + (UINTN)desc[i + 1];
            if (item_len > dlen - i) {
                break;
            }
            i += item_len;
            continue;
        }

        /* Short item: size code in bits 1..0 (0,1,2,4 bytes). */
        UINT8 size_code = b0 & 0x03;
        UINTN data_len = (size_code == 3) ? 4 : size_code;
        if (1 + data_len > dlen - i) {
            break;
        }

        /* Global item (type == 1) with tag Usage Page (tag == 0): prefix 0x04..0x07 */
        UINT8 type = (b0 >> 2) & 0x03;
        UINT8 tag = (b0 >> 4) & 0x0F;
        if (type == 1 && tag == 0 && data_len >= 2) {
            UINT32 up = 0;
            for (UINTN j = 0; j < data_len; j++) {
                up |= ((UINT32)desc[i + 1 + j]) << (8 * j);
            }
            if (up == 0xF1D0) {
                return 1;
            }
        }
        i += 1 + data_len;
    }
    return 0;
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
    /* OVMF reports short transfers as EFI_DEVICE_ERROR even though the
     * report descriptor was delivered, so parse the zero-padded buffer. */
    (void)hid_get_report_desc(io, ifd.InterfaceNumber, desc, &dlen);
    if (!report_desc_has_fido_usage(desc, dlen))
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

UINTN gkut2_hid_find_all(GKUT2_HID *hids, UINTN max_hids) {
    EFI_GUID guid = EFI_USB_IO_PROTOCOL_GUID;
    EFI_HANDLE *handles = NULL;
    UINTN n = 0;
    UINTN found_count = 0;

    if (hids == NULL || max_hids == 0)
        return 0;

    EFI_STATUS st = BS->LocateHandleBuffer(ByProtocol, &guid, NULL, &n, &handles);
    if (EFI_ERROR(st))
        return 0;

    int n_hid = 0, n_usage = 0;
    for (UINTN i = 0; i < n && found_count < max_hids; i++) {
        EFI_USB_IO_PROTOCOL *io = NULL;
        if (EFI_ERROR(BS->HandleProtocol(handles[i], &guid, (VOID **)&io)))
            continue;
        UINT8 ifnum, ep_in, ep_out;
        if (hid_is_fido(io, &ifnum, &ep_in, &ep_out, &n_hid, &n_usage)) {
            memset(&hids[found_count], 0, sizeof(hids[found_count]));
            hids[found_count].io = io;
            hids[found_count].ep_in = ep_in;
            hids[found_count].ep_out = ep_out;
            hids[found_count].cid = GKUT2_HID_BROADCAST_CID;
            hids[found_count].present = 1;
            printf("FIDO2: HID iface %u, endpoints in 0x%02x out 0x%02x\n",
                   ifnum, ep_in, ep_out);
            found_count++;
        }
    }
    BS->FreePool(handles);
    if (found_count == 0)
        printf("FIDO2: %u USB interfaces, %d HID, %d FIDO HID\n",
               (unsigned)n, n_hid, n_usage);
    return found_count;
}

EFI_STATUS gkut2_hid_find(GKUT2_HID *hid) {
    return (gkut2_hid_find_all(hid, 1) > 0) ? EFI_SUCCESS : EFI_NOT_FOUND;
}

static EFI_STATUS hid_send_report(GKUT2_HID *hid, const UINT8 *report) {
    UINT8 buf[GKUT2_HID_REPORT_SIZE];
    memcpy(buf, report, GKUT2_HID_REPORT_SIZE);
    UINTN len = GKUT2_HID_REPORT_SIZE;
    UINT32 status = 0;
    EFI_STATUS st = hid->io->UsbSyncInterruptTransfer(hid->io, hid->ep_out, buf,
                                                      &len, 1000, &status);
    explicit_bzero(buf, sizeof(buf));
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
    if (EFI_ERROR(st)) {
        printf("FIDO2: in ep 0x%02x st=%lu usb=%lx len=%lu\n", hid->ep_in,
               (unsigned long)st, (unsigned long)status, (unsigned long)len);
        return st;
    }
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

/* Receive one framed message, reassembled into resp (incl. leading status),
 * bounded by a wall-clock deadline so keepalives cannot stall boot. */
static EFI_STATUS hid_recv_msg(GKUT2_HID *hid, UINT32 cid, UINT8 *resp,
                               UINTN resp_max, UINTN *resp_len, UINTN timeout_ms) {
    UINT8 report[GKUT2_HID_REPORT_SIZE];
    UINTN total = 0, got = 0;
    UINT8 expect_seq = 0;
    int first = 1;
    time_t deadline = getsecs() + (time_t)((timeout_ms + 999) / 1000) + 1;

    /* Wait for the initial packet; skip keepalives (0x3B) and stray CIDs. */
    for (;;) {
        time_t now = getsecs();
        if (now >= deadline) {
            explicit_bzero(report, sizeof(report));
            return EFI_TIMEOUT;
        }
        UINTN rem_ms = (UINTN)(deadline - now) * 1000;
        if (rem_ms > timeout_ms)
            rem_ms = timeout_ms;
        EFI_STATUS st = hid_recv_report(hid, report, rem_ms);
        if (EFI_ERROR(st)) {
            explicit_bzero(report, sizeof(report));
            return st;
        }
        if (get_cid(report) != cid)
            continue;
        UINT8 cmd = report[4] & 0x7F;
        if (cmd == 0x3B)        /* CTAPHID_KEEPALIVE */
            continue;
        if (cmd == 0x3F) {      /* CTAPHID_ERROR */
            explicit_bzero(report, sizeof(report));
            return EFI_DEVICE_ERROR;
        }
        break;
    }

    for (;;) {
        if (first) {
            if ((report[4] & 0x80) == 0) {
                explicit_bzero(report, sizeof(report));
                return EFI_DEVICE_ERROR;
            }
            total = ((UINTN)report[5] << 8) | report[6];
            if (total > resp_max) {
                explicit_bzero(report, sizeof(report));
                return EFI_BUFFER_TOO_SMALL;
            }
            UINTN chunk = GKUT2_HID_REPORT_SIZE - 7;
            if (chunk > total)
                chunk = total;
            memcpy(resp, report + 7, chunk);
            got = chunk;
            first = 0;
            if (got >= total)
                break;
        } else {
            if (report[4] != expect_seq++) {
                explicit_bzero(report, sizeof(report));
                return EFI_DEVICE_ERROR;
            }
            UINTN chunk = GKUT2_HID_REPORT_SIZE - 5;
            if (chunk > total - got)
                chunk = total - got;
            memcpy(resp + got, report + 5, chunk);
            got += chunk;
            if (got >= total)
                break;
        }

        for (;;) {
            time_t now = getsecs();
            if (now >= deadline) {
                explicit_bzero(report, sizeof(report));
                return EFI_TIMEOUT;
            }
            EFI_STATUS st = hid_recv_report(hid, report, 1000);
            if (EFI_ERROR(st)) {
                explicit_bzero(report, sizeof(report));
                return st;
            }
            if (get_cid(report) == cid)
                break;
        }
    }

    explicit_bzero(report, sizeof(report));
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
    if (rlen < 17 || memcmp(resp, nonce, 8) != 0) {
        printf("FIDO2: init nonce mismatch\n");
        return EFI_DEVICE_ERROR;
    }
    hid->cid = get_cid(resp + 8);
    printf("FIDO2: security key ready\n");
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
