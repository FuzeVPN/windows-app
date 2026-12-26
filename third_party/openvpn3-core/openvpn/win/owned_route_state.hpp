// SPDX-License-Identifier: MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception
// FuzeVPN addition to the OpenVPN 3 Core tree; not part of upstream OpenVPN 3.
// Inventory: fuzevpn-patches/FUZEVPN-LOCAL-CHANGES.md
#pragma once
#include <winsock2.h>
#include <windows.h>

namespace openvpn::Win {
// Creation is atomic in IP Helper. An existing tuple is usable but remains
// owned by its creator, including when it appeared concurrently with our call.
class OwnedRouteState {
public:
    template<typename Create> DWORD CreateRoute(Create create) {
        if (owned_) return ERROR_SUCCESS;
        const DWORD status = create();
        if (status == ERROR_SUCCESS) owned_ = true;
        return status == ERROR_OBJECT_ALREADY_EXISTS ? ERROR_SUCCESS : status;
    }
    template<typename Remove> DWORD RemoveRoute(Remove remove) {
        if (!owned_) return ERROR_SUCCESS;
        const DWORD status = remove();
        if (status == ERROR_SUCCESS || status == ERROR_NOT_FOUND || status == ERROR_FILE_NOT_FOUND) {
            owned_ = false;
            return ERROR_SUCCESS;
        }
        return status;
    }
    bool owned() const { return owned_; }
    void MarkCreated() { owned_ = true; }
private:
    bool owned_ = false;
};
} // namespace openvpn::Win
