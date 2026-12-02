#ifndef _GKUT2_HID_H_
#define _GKUT2_HID_H_

#include <efi.h>
#include "Protocol/UsbIo.h"

#define GKUT2_HID_REPORT_SIZE 64
#define GKUT2_HID_BROADCAST_CID 0xFFFFFFFF
#define GKUT2_MAX_HID 8
#define CTAP_CMD_INIT   0x86
#define CTAP_CMD_CBOR   0x90
#define CTAP_CMD_CANCEL 0xBE

typedef struct {
    EFI_USB_IO_PROTOCOL *io;
    UINT8 ep_in;
    UINT8 ep_out;
    UINT32 cid;
    int present;
} GKUT2_HID;

/* Find all FIDO HID devices (usage page 0xF1D0). Returns number found. */
UINTN gkut2_hid_find_all(GKUT2_HID *hids, UINTN max_hids);
/* Find the first FIDO HID device (usage page 0xF1D0). Returns EFI_SUCCESS if found. */
EFI_STATUS gkut2_hid_find(GKUT2_HID *hid);
/* Allocate a channel (INIT). */
EFI_STATUS gkut2_hid_init(GKUT2_HID *hid);
/* Send a CTAP command (cmd byte + payload) and reassemble the response.
 * resp[0] is the status byte; *resp_len includes it. */
EFI_STATUS gkut2_hid_xfer(GKUT2_HID *hid, UINT8 cmd,
                          const UINT8 *payload, UINTN payload_len,
                          UINT8 *resp, UINTN resp_max, UINTN *resp_len);

#endif
