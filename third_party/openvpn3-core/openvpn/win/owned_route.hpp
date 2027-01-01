// SPDX-License-Identifier: MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception
// FuzeVPN addition to the OpenVPN 3 Core tree; not part of upstream OpenVPN 3.
// Inventory: fuzevpn-patches/FUZEVPN-LOCAL-CHANGES.md
#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <memory>
#include <stdexcept>
#include <string>
#include <openvpn/common/action.hpp>
#include <openvpn/win/command_context.hpp>
#include <openvpn/win/call.hpp>
#include <openvpn/win/fuze_network_journal.hpp>
#include <openvpn/win/owned_route_state.hpp>
#include <openvpn/win/owned_route_row.hpp>

namespace openvpn::Win {
struct OwnedRoute {
    MIB_IPFORWARD_ROW2 row{};
    OwnedRouteState ownership;
    std::string creation_command;
};
class OwnedRouteAction final : public Action {
public:
    OwnedRouteAction(std::shared_ptr<OwnedRoute> route, bool create) : route_(std::move(route)), create_(create) {}
    void execute(std::ostream& output) override {
        if (CommandCancelled()) throw std::runtime_error("route action cancelled");
        DWORD status = ERROR_SUCCESS;
        if (create_ && !route_->creation_command.empty()) {
            const auto before = Lookup();
            if (before == ERROR_SUCCESS) return; // Borrow the exact existing tuple.
            if (before != ERROR_NOT_FOUND && before != ERROR_FILE_NOT_FOUND) {
                RecordCommandFailure(DiagnosticAction::route_lookup, before);
                throw std::runtime_error("cannot inspect Windows route before creation");
            }
            try { call(route_->creation_command, false); }
            catch (const win_call_exit& failure) {
                // Another creator can win the race after the initial lookup.
                // Our failed add confers no right to remove that tuple.
                if (Lookup() == ERROR_SUCCESS) return;
                RecordCommandFailure(DiagnosticAction::command_route_add, failure.code());
                throw;
            } catch (...) {
                // A stopped command may have added the route, which did not
                // exist just before. Only our removal can take it away.
                RecordCommandFailure(DiagnosticAction::command_route_add);
                route_->ownership.MarkCreated();
                JournalOwnedRoute(route_->row, true);
                throw;
            }
            route_->ownership.MarkCreated();
            JournalOwnedRoute(route_->row, true);
            status = Lookup();
        } else if (create_) {
            status = route_->ownership.CreateRoute([&] { return CreateIpForwardEntry2(&route_->row); });
            if (status == ERROR_SUCCESS && route_->ownership.owned()) JournalOwnedRoute(route_->row, true);
        } else {
            const bool owned = route_->ownership.owned();
            status = route_->ownership.RemoveRoute([&] { return DeleteIpForwardEntry2(&route_->row); });
            if (status == ERROR_SUCCESS && owned) JournalOwnedRoute(route_->row, false);
        }
        output << to_string() << '\n';
        if (status != ERROR_SUCCESS) {
            RecordCommandFailure(create_ ? DiagnosticAction::route_create : DiagnosticAction::route_remove, status);
            throw std::runtime_error("Windows route action failed: " + std::to_string(status));
        }
    }
    void RestoreIfLost(DWORD tunnel_interface) noexcept {
        const auto& row = route_->row;
        if (!route_->ownership.owned() || row.InterfaceIndex == tunnel_interface) return;
        const auto status = Lookup();
        if (status != ERROR_NOT_FOUND && status != ERROR_FILE_NOT_FOUND) return;

        // Wait for the same adapter and next hop to carry this family again.
        auto gateway = row;
        gateway.DestinationPrefix = {};
        gateway.DestinationPrefix.Prefix.si_family = row.DestinationPrefix.Prefix.si_family;
        if (GetIpForwardEntry2(&gateway) == NO_ERROR)
            CreateIpForwardEntry2(&row); // Already owned and journaled. Retry on the next pass.
    }
    std::string to_string() const override { return create_ ? "Create owned VPN route" : "Remove owned VPN route"; }
private:
    DWORD Lookup() const { auto row = route_->row; return GetIpForwardEntry2(&row); }
    std::shared_ptr<OwnedRoute> route_;
    bool create_;
};
inline void AddOwnedRoutePair(ActionList& create, ActionList& cleanup,
    const std::string& destination, unsigned prefix, DWORD interface_index,
    const std::string& gateway, ULONG metric, const std::string& creation_command = {}) {
    auto route = std::make_shared<OwnedRoute>();
    if (!BuildOwnedRouteRow(destination, prefix, interface_index, gateway, metric, &route->row))
        throw std::runtime_error("invalid Windows route tuple");
    route->creation_command = creation_command;
    create.add(new OwnedRouteAction(route, true));
    cleanup.add(new OwnedRouteAction(std::move(route), false));
}
} // namespace openvpn::Win
