#ifndef _GKUT2_USBIO_H_
#define _GKUT2_USBIO_H_

/* Minimal EFI_USB_IO_PROTOCOL definitions (UEFI spec 2.10, §17).
 * The FreeBSD loader ships the GUID (efiapi.h) but not the protocol struct;
 * we define just what the FIDO2 HID transport needs. The function order must
 * match EDK2's MdePkg/Include/Protocol/UsbIo.h exactly. */

#include <efi.h>

#define EFI_USB_IO_PROTOCOL_GUID \
    { 0x2B2F68D6, 0x0CD2, 0x44cf, { 0x8E, 0x8B, 0xBB, 0xA2, 0x0B, 0x1B, 0x5B, 0x75 } }

typedef struct _EFI_USB_IO_PROTOCOL EFI_USB_IO_PROTOCOL;

#define EFI_USB_NO_DIRECTION   0x00
#define EFI_USB_DIRECTION_OUT  0x00
#define EFI_USB_DIRECTION_IN   0x80

#define EFI_USB_SPEED_FULL 0x0000
#define EFI_USB_SPEED_LOW  0x0001
#define EFI_USB_SPEED_HIGH 0x0002

typedef struct {
    UINT8 Length;
    UINT8 DescriptorType;
    UINT16 BcdUSB;
    UINT8 DeviceClass;
    UINT8 DeviceSubClass;
    UINT8 DeviceProtocol;
    UINT8 MaxPacketSize0;
    UINT16 IdVendor;
    UINT16 IdProduct;
    UINT16 BcdDevice;
    UINT8 StrManufacturer;
    UINT8 StrProduct;
    UINT8 StrSerialNumber;
    UINT8 NumConfigurations;
} EFI_USB_DEVICE_DESCRIPTOR;

typedef struct {
    UINT8 Length;
    UINT8 DescriptorType;
    UINT16 TotalLength;
    UINT8 NumInterfaces;
    UINT8 ConfigurationValue;
    UINT8 Configuration;
    UINT8 Attributes;
    UINT8 MaxPower;
} EFI_USB_CONFIG_DESCRIPTOR;

typedef struct {
    UINT8 Length;
    UINT8 DescriptorType;
    UINT8 InterfaceNumber;
    UINT8 AlternateSetting;
    UINT8 NumEndpoints;
    UINT8 InterfaceClass;
    UINT8 InterfaceSubClass;
    UINT8 InterfaceProtocol;
    UINT8 Interface;
} EFI_USB_INTERFACE_DESCRIPTOR;

typedef struct {
    UINT8 Length;
    UINT8 DescriptorType;
    UINT8 EndpointAddress;
    UINT8 Attributes;
    UINT16 MaxPacketSize;
    UINT8 Interval;
} EFI_USB_ENDPOINT_DESCRIPTOR;

typedef enum {
    EfiUsbDataIn,
    EfiUsbDataOut,
    EfiUsbNoData
} EFI_USB_DATA_DIRECTION;

typedef struct {
    UINT8 RequestType;
    UINT8 Request;
    UINT16 Value;
    UINT16 Index;
    UINT16 Length;
} EFI_USB_DEVICE_REQUEST;

typedef EFI_STATUS (EFIAPI *EFI_ASYNC_USB_TRANSFER_CALLBACK)(
    IN VOID *Data, IN UINTN DataLength, IN VOID *Context, IN UINT32 Status);

typedef EFI_STATUS (EFIAPI *EFI_USB_IO_CONTROL_TRANSFER)(
    IN EFI_USB_IO_PROTOCOL *This, IN EFI_USB_DEVICE_REQUEST *Request,
    IN EFI_USB_DATA_DIRECTION Direction, IN UINT32 Timeout,
    IN OUT VOID *Data, IN UINTN DataLength, OUT UINT32 *Status);

typedef EFI_STATUS (EFIAPI *EFI_USB_IO_BULK_TRANSFER)(
    IN EFI_USB_IO_PROTOCOL *This, IN UINT8 DeviceEndpoint,
    IN OUT VOID *Data, IN OUT UINTN *DataLength, IN UINTN Timeout,
    OUT UINT32 *Status);

typedef EFI_STATUS (EFIAPI *EFI_USB_IO_ASYNC_INTERRUPT_TRANSFER)(
    IN EFI_USB_IO_PROTOCOL *This, IN UINT8 DeviceEndpoint,
    IN BOOLEAN IsNewTransfer, IN UINTN PollingInterval,
    IN UINTN DataLength, IN EFI_ASYNC_USB_TRANSFER_CALLBACK InterruptCallback,
    IN VOID *Context);

typedef EFI_STATUS (EFIAPI *EFI_USB_IO_SYNC_INTERRUPT_TRANSFER)(
    IN EFI_USB_IO_PROTOCOL *This, IN UINT8 DeviceEndpoint,
    IN OUT VOID *Data, IN OUT UINTN *DataLength, IN UINTN Timeout,
    OUT UINT32 *Status);

typedef EFI_STATUS (EFIAPI *EFI_USB_IO_ISOCHRONOUS_TRANSFER)(
    IN EFI_USB_IO_PROTOCOL *This, IN UINT8 DeviceEndpoint,
    IN OUT VOID *Data, IN UINTN DataLength, OUT UINT32 *Status);

typedef EFI_STATUS (EFIAPI *EFI_USB_IO_ASYNC_ISOCHRONOUS_TRANSFER)(
    IN EFI_USB_IO_PROTOCOL *This, IN UINT8 DeviceEndpoint,
    IN OUT VOID *Data, IN UINTN DataLength,
    IN EFI_ASYNC_USB_TRANSFER_CALLBACK IsochronousCallback, IN VOID *Context);

typedef EFI_STATUS (EFIAPI *EFI_USB_IO_GET_DEVICE_DESCRIPTOR)(
    IN EFI_USB_IO_PROTOCOL *This,
    OUT EFI_USB_DEVICE_DESCRIPTOR *DeviceDescriptor);

typedef EFI_STATUS (EFIAPI *EFI_USB_IO_GET_CONFIG_DESCRIPTOR)(
    IN EFI_USB_IO_PROTOCOL *This,
    OUT EFI_USB_CONFIG_DESCRIPTOR *ConfigurationDescriptor);

typedef EFI_STATUS (EFIAPI *EFI_USB_IO_GET_INTERFACE_DESCRIPTOR)(
    IN EFI_USB_IO_PROTOCOL *This,
    OUT EFI_USB_INTERFACE_DESCRIPTOR *InterfaceDescriptor);

typedef EFI_STATUS (EFIAPI *EFI_USB_IO_GET_ENDPOINT_DESCRIPTOR)(
    IN EFI_USB_IO_PROTOCOL *This, IN UINT8 EndpointIndex,
    OUT EFI_USB_ENDPOINT_DESCRIPTOR *EndpointDescriptor);

typedef EFI_STATUS (EFIAPI *EFI_USB_IO_GET_STRING_DESCRIPTOR)(
    IN EFI_USB_IO_PROTOCOL *This, IN UINT16 LangID, IN UINT8 StringID,
    OUT CHAR16 **String);

typedef EFI_STATUS (EFIAPI *EFI_USB_IO_GET_SUPPORTED_LANGUAGE)(
    IN EFI_USB_IO_PROTOCOL *This, OUT UINT16 **LangIDTable,
    OUT UINT16 *TableSize);

typedef EFI_STATUS (EFIAPI *EFI_USB_IO_PORT_RESET)(
    IN EFI_USB_IO_PROTOCOL *This);

struct _EFI_USB_IO_PROTOCOL {
    EFI_USB_IO_CONTROL_TRANSFER             UsbControlTransfer;
    EFI_USB_IO_BULK_TRANSFER                UsbBulkTransfer;
    EFI_USB_IO_ASYNC_INTERRUPT_TRANSFER     UsbAsyncInterruptTransfer;
    EFI_USB_IO_SYNC_INTERRUPT_TRANSFER      UsbSyncInterruptTransfer;
    EFI_USB_IO_ISOCHRONOUS_TRANSFER         UsbIsochronousTransfer;
    EFI_USB_IO_ASYNC_ISOCHRONOUS_TRANSFER   UsbAsyncIsochronousTransfer;
    EFI_USB_IO_GET_DEVICE_DESCRIPTOR        UsbGetDeviceDescriptor;
    EFI_USB_IO_GET_CONFIG_DESCRIPTOR        UsbGetConfigDescriptor;
    EFI_USB_IO_GET_INTERFACE_DESCRIPTOR     UsbGetInterfaceDescriptor;
    EFI_USB_IO_GET_ENDPOINT_DESCRIPTOR      UsbGetEndpointDescriptor;
    EFI_USB_IO_GET_STRING_DESCRIPTOR        UsbGetStringDescriptor;
    EFI_USB_IO_GET_SUPPORTED_LANGUAGE       UsbGetSupportedLanguages;
    EFI_USB_IO_PORT_RESET                   UsbPortReset;
};

#endif
