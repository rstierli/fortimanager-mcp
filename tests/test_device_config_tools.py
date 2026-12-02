"""Tests for device-DB configuration tools (issue #45).

Uses only neutral/example values (RFC 5737 documentation IPs, generic
interface names) since this is a public repository.
"""

import inspect
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from fortimanager_mcp.api.client import FortiManagerClient
from fortimanager_mcp.tools import device_config_tools


class TestCreateDeviceInterface:
    @pytest.mark.asyncio
    async def test_creates_vlan_subinterface_in_device_db(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.add.return_value = (0, {"name": "vlan15"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_interface(
                device="FGT-01",
                name="vlan15",
                parent="internal",
                vlanid=15,
                ip="192.0.2.254/24",
                allowaccess=["ping", "https"],
                role="lan",
                alias="users",
            )

        assert result.get("success") is True
        args, kwargs = mock_fmg_instance.add.call_args
        assert args[0] == "/pm/config/device/FGT-01/global/system/interface"
        data = kwargs["data"]
        assert data["name"] == "vlan15"
        assert data["type"] == "vlan"
        assert data["interface"] == "internal"
        assert data["vlanid"] == 15
        assert data["ip"] == ["192.0.2.254", "255.255.255.0"]
        assert data["mode"] == "static"
        assert data["allowaccess"] == ["ping", "https"]
        assert data["role"] == "lan"
        assert data["alias"] == "users"
        assert data["vdom"] == "root"

    @pytest.mark.asyncio
    async def test_rejects_out_of_range_vlanid(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_interface(
                device="FGT-01", name="vlan5000", parent="internal", vlanid=5000
            )

        assert "error" in result
        mock_fmg_instance.add.assert_not_called()


class TestUpdateDeviceInterface:
    @pytest.mark.asyncio
    async def test_updates_only_provided_fields(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.update.return_value = (0, {"name": "vlan15"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_interface(
                device="FGT-01", name="vlan15", ip="198.51.100.1/24", alias="printers"
            )

        assert result.get("success") is True
        args, kwargs = mock_fmg_instance.update.call_args
        assert args[0] == "/pm/config/device/FGT-01/global/system/interface/vlan15"
        data = kwargs["data"]
        assert data == {
            "ip": ["198.51.100.1", "255.255.255.0"],
            "mode": "static",
            "alias": "printers",
        }

    @pytest.mark.asyncio
    async def test_no_fields_is_an_error(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_interface(
                device="FGT-01", name="vlan15"
            )

        assert "error" in result
        mock_fmg_instance.update.assert_not_called()


class TestDeleteDeviceInterface:
    @pytest.mark.asyncio
    async def test_deletes_by_name(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.delete.return_value = (0, {})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.delete_device_interface(
                device="FGT-01", name="vlan15"
            )

        assert result.get("success") is True
        args, _ = mock_fmg_instance.delete.call_args
        assert args[0] == "/pm/config/device/FGT-01/global/system/interface/vlan15"


MOCK_DHCP_SERVERS = [
    {
        "id": 1,
        "interface": ["vlan15"],
        "ip-range": [{"id": 1, "start-ip": "192.0.2.32", "end-ip": "192.0.2.200"}],
        "netmask": "255.255.255.0",
        "default-gateway": "192.0.2.254",
        "dns-service": 0,
        "status": 1,
    },
]


class TestListDeviceDhcpServers:
    @pytest.mark.asyncio
    async def test_lists_vdom_scoped_servers(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (0, MOCK_DHCP_SERVERS)

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.list_device_dhcp_servers(device="FGT-01")

        assert result["count"] == 1
        assert result["dhcp_servers"] == MOCK_DHCP_SERVERS
        args, _ = mock_fmg_instance.get.call_args
        assert args[0] == "/pm/config/device/FGT-01/vdom/root/system/dhcp/server"


class TestCreateDeviceDhcpServer:
    @pytest.mark.asyncio
    async def test_creates_scope_with_range_and_gateway(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.add.return_value = (0, {"id": 2})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_dhcp_server(
                device="FGT-01",
                interface="vlan15",
                start_ip="192.0.2.32",
                end_ip="192.0.2.200",
                netmask="255.255.255.0",
                default_gateway="192.0.2.254",
                dns_servers=["192.0.2.253", "198.51.100.53"],
            )

        assert result.get("success") is True
        args, kwargs = mock_fmg_instance.add.call_args
        assert args[0] == "/pm/config/device/FGT-01/vdom/root/system/dhcp/server"
        data = kwargs["data"]
        assert data["interface"] == "vlan15"
        assert data["ip-range"] == [{"id": 1, "start-ip": "192.0.2.32", "end-ip": "192.0.2.200"}]
        assert data["netmask"] == "255.255.255.0"
        assert data["default-gateway"] == "192.0.2.254"
        assert data["dns-service"] == "specify"
        assert data["dns-server1"] == "192.0.2.253"
        assert data["dns-server2"] == "198.51.100.53"

    @pytest.mark.asyncio
    async def test_defaults_dns_to_system_dns(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.add.return_value = (0, {"id": 2})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_dhcp_server(
                device="FGT-01",
                interface="vlan15",
                start_ip="192.0.2.32",
                end_ip="192.0.2.200",
                netmask="255.255.255.0",
            )

        assert result.get("success") is True
        data = mock_fmg_instance.add.call_args.kwargs["data"]
        assert data["dns-service"] == "default"
        assert "dns-server1" not in data

    @pytest.mark.asyncio
    async def test_rejects_more_than_four_dns_servers(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_dhcp_server(
                device="FGT-01",
                interface="vlan15",
                start_ip="192.0.2.32",
                end_ip="192.0.2.200",
                netmask="255.255.255.0",
                dns_servers=["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"],
            )

        assert "at most 4" in result["error"]
        mock_fmg_instance.add.assert_not_called()

    @pytest.mark.asyncio
    async def test_four_dns_servers_fill_the_four_slots(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """A DHCP scope has four DNS slots (dns-server1 to dns-server4 in the
        FortiOS CLI reference)."""
        mock_fmg_instance.add.return_value = (0, {"id": 1})
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_dhcp_server(
                device="FGT-01",
                interface="vlan15",
                start_ip="192.0.2.32",
                end_ip="192.0.2.200",
                netmask="255.255.255.0",
                dns_servers=["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"],
            )

        assert result.get("success") is True
        data = mock_fmg_instance.add.call_args.kwargs["data"]
        assert [data[f"dns-server{i}"] for i in (1, 2, 3, 4)] == [
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.3",
            "192.0.2.4",
        ]

    @pytest.mark.asyncio
    async def test_rejects_bad_ip(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_dhcp_server(
                device="FGT-01",
                interface="vlan15",
                start_ip="not-an-ip",
                end_ip="192.0.2.200",
                netmask="255.255.255.0",
            )

        assert "error" in result
        mock_fmg_instance.add.assert_not_called()


class TestUpdateDeviceDhcpServer:
    @pytest.mark.asyncio
    async def test_updates_by_id(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.update.return_value = (0, {"id": 1})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_dhcp_server(
                device="FGT-01",
                dhcp_server_id=1,
                start_ip="192.0.2.50",
                end_ip="192.0.2.99",
                lease_time=7200,
            )

        assert result.get("success") is True
        args, kwargs = mock_fmg_instance.update.call_args
        assert args[0] == "/pm/config/device/FGT-01/vdom/root/system/dhcp/server/1"
        data = kwargs["data"]
        assert data["ip-range"] == [{"id": 1, "start-ip": "192.0.2.50", "end-ip": "192.0.2.99"}]
        assert data["lease-time"] == 7200

    @pytest.mark.asyncio
    async def test_range_requires_both_ends(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_dhcp_server(
                device="FGT-01", dhcp_server_id=1, start_ip="192.0.2.50"
            )

        assert "error" in result
        mock_fmg_instance.update.assert_not_called()

    async def _sent_for(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        dns_servers: list[str] | None,
        **more: Any,
    ) -> dict[str, Any]:
        mock_fmg_instance.update.return_value = (0, {"id": 1})
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_dhcp_server(
                device="FGT-01", dhcp_server_id=1, dns_servers=dns_servers, **more
            )
        assert result.get("success") is True
        data: dict[str, Any] = mock_fmg_instance.update.call_args.kwargs["data"]
        return data

    @pytest.mark.asyncio
    async def test_one_dns_server_clears_the_other_slots(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """The list replaces the served set (#139 item 2).

        Measured on FortiManager 8.0.2 with a model device: an update that
        sends dns-server1 alone leaves dns-server2 and dns-server3 as they
        were stored, and an update that sends 0.0.0.0 for a slot clears it.
        A scope there has a fourth slot, and a write to it is accepted.
        """
        data = await self._sent_for(mock_client, mock_fmg_instance, ["192.0.2.53"])

        assert data == {
            "dns-service": "specify",
            "dns-server1": "192.0.2.53",
            "dns-server2": "0.0.0.0",
            "dns-server3": "0.0.0.0",
            "dns-server4": "0.0.0.0",
        }

    @pytest.mark.asyncio
    async def test_two_dns_servers_clear_the_last_two_slots(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        data = await self._sent_for(mock_client, mock_fmg_instance, ["192.0.2.53", "198.51.100.53"])

        assert data["dns-server1"] == "192.0.2.53"
        assert data["dns-server2"] == "198.51.100.53"
        assert data["dns-server3"] == "0.0.0.0"
        assert data["dns-server4"] == "0.0.0.0"

    @pytest.mark.asyncio
    async def test_four_dns_servers_fill_every_slot(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        data = await self._sent_for(
            mock_client, mock_fmg_instance, ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]
        )

        assert [data[f"dns-server{i}"] for i in (1, 2, 3, 4)] == [
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.3",
            "192.0.2.4",
        ]

    @pytest.mark.asyncio
    async def test_five_dns_servers_are_refused(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_dhcp_server(
                device="FGT-01",
                dhcp_server_id=1,
                dns_servers=["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"],
            )

        assert "at most 4" in result["error"]
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_an_empty_list_goes_back_to_the_devices_own_dns(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """As on create, where no server means dns-service default. It sent
        "specify" with no server before, which changed nothing (measured)."""
        data = await self._sent_for(mock_client, mock_fmg_instance, [])

        assert data == {"dns-service": "default"}

    @pytest.mark.asyncio
    async def test_no_dns_argument_leaves_dns_alone(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        data = await self._sent_for(mock_client, mock_fmg_instance, None, lease_time=7200)

        assert data == {"lease-time": 7200}


class TestDeleteDeviceDhcpServer:
    @pytest.mark.asyncio
    async def test_deletes_by_id(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.delete.return_value = (0, {})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.delete_device_dhcp_server(
                device="FGT-01", dhcp_server_id=1
            )

        assert result.get("success") is True
        args, _ = mock_fmg_instance.delete.call_args
        assert args[0] == "/pm/config/device/FGT-01/vdom/root/system/dhcp/server/1"


class TestDhcpServerIdValidation:
    """The id goes into the URL, so each tool checks it itself, as #71 and
    #83 did for task and capture ids (#139 item 10). Both MCP routes refuse
    a non-integer already; this is the call made as a function.

    The appliance call is mocked to succeed, so only the guard can produce
    the error."""

    @pytest.mark.parametrize("bad", ["1", "1/../2", True, 1.5, -1, None])
    @pytest.mark.asyncio
    async def test_update_refuses_a_bad_id(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock, bad: Any
    ) -> None:
        mock_fmg_instance.update.return_value = (0, {})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_dhcp_server(
                device="FGT-01", dhcp_server_id=bad, lease_time=7200
            )

        assert result.get("error_code") == "validation_error"
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.parametrize("bad", ["1", "1/../2", True, 1.5, -1, None])
    @pytest.mark.asyncio
    async def test_delete_refuses_a_bad_id(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock, bad: Any
    ) -> None:
        mock_fmg_instance.delete.return_value = (0, {})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.delete_device_dhcp_server(
                device="FGT-01", dhcp_server_id=bad
            )

        assert result.get("error_code") == "validation_error"
        mock_fmg_instance.delete.assert_not_called()


class TestListDeviceVaps:
    @pytest.mark.asyncio
    async def test_lists_vaps(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (
            0,
            [{"name": "TEST", "ssid": "TEST", "security": "wpa2-only-personal"}],
        )

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.list_device_vaps(device="FGT-01")

        assert result["count"] == 1
        assert result["vaps"][0]["ssid"] == "TEST"
        args, _ = mock_fmg_instance.get.call_args
        assert args[0] == "/pm/config/device/FGT-01/vdom/root/wireless-controller/vap"


class TestCreateDeviceVap:
    @pytest.mark.asyncio
    async def test_creates_ssid_with_vlan_mapping(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.add.return_value = (0, {"name": "TEST"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_vap(
                device="FGT-01",
                name="TEST",
                ssid="TEST",
                security="wpa2-only-personal",
                passphrase="s3cretpass",
                vlanid=15,
            )

        assert result.get("success") is True
        args, kwargs = mock_fmg_instance.add.call_args
        assert args[0] == "/pm/config/device/FGT-01/vdom/root/wireless-controller/vap"
        data = kwargs["data"]
        assert data["name"] == "TEST"
        assert data["ssid"] == "TEST"
        assert data["security"] == "wpa2-only-personal"
        assert data["passphrase"] == "s3cretpass"
        assert data["vlanid"] == 15

    @pytest.mark.asyncio
    async def test_result_never_echoes_the_passphrase(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # FMG echoes the created object back, secret included
        mock_fmg_instance.add.return_value = (
            0,
            {"name": "TEST", "passphrase": "s3cretpass"},
        )

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_vap(
                device="FGT-01",
                name="TEST",
                ssid="TEST",
                security="wpa2-only-personal",
                passphrase="s3cretpass",
            )

        assert result.get("success") is True
        assert "s3cretpass" not in repr(result)

    @pytest.mark.asyncio
    async def test_rejects_short_passphrase(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_vap(
                device="FGT-01",
                name="TEST",
                ssid="TEST",
                security="wpa2-only-personal",
                passphrase="short",
            )

        assert "error" in result
        mock_fmg_instance.add.assert_not_called()

    @pytest.mark.asyncio
    async def test_sae_sends_sae_password_not_passphrase(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # FMG keeps the SAE credential in its own field; sending `passphrase`
        # for wpa3-sae is rejected with "vap sae password must be not empty".
        mock_fmg_instance.add.return_value = (0, {"name": "TEST"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_vap(
                device="FGT-01",
                name="TEST",
                ssid="TEST",
                security="wpa3-sae",
                passphrase="s3cretpass",
            )

        assert result.get("success") is True
        data = mock_fmg_instance.add.call_args.kwargs["data"]
        assert data["sae-password"] == "s3cretpass"
        assert "passphrase" not in data

    @pytest.mark.asyncio
    async def test_sae_enables_pmf(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.add.return_value = (0, {"name": "TEST"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            await device_config_tools.create_device_vap(
                device="FGT-01",
                name="TEST",
                ssid="TEST",
                security="wpa3-sae",
                passphrase="s3cretpass",
            )

        assert mock_fmg_instance.add.call_args.kwargs["data"]["pmf"] == "enable"

    @pytest.mark.asyncio
    async def test_sae_transition_sends_both_credentials(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # Transition mode runs a WPA2 leg alongside SAE, so both fields apply.
        mock_fmg_instance.add.return_value = (0, {"name": "TEST"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            await device_config_tools.create_device_vap(
                device="FGT-01",
                name="TEST",
                ssid="TEST",
                security="wpa3-sae-transition",
                passphrase="s3cretpass",
            )

        data = mock_fmg_instance.add.call_args.kwargs["data"]
        assert data["sae-password"] == "s3cretpass"
        assert data["passphrase"] == "s3cretpass"

    @pytest.mark.asyncio
    async def test_sae_rejects_missing_password(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_vap(
                device="FGT-01", name="TEST", ssid="TEST", security="wpa3-sae"
            )

        assert "error" in result
        mock_fmg_instance.add.assert_not_called()

    @pytest.mark.asyncio
    async def test_result_never_echoes_the_sae_password(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.add.return_value = (
            0,
            {"name": "TEST", "sae-password": "s3cretpass"},
        )

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_vap(
                device="FGT-01",
                name="TEST",
                ssid="TEST",
                security="wpa3-sae",
                passphrase="s3cretpass",
            )

        assert result.get("success") is True
        assert "s3cretpass" not in repr(result)

    @pytest.mark.asyncio
    async def test_list_strips_the_sae_password(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (
            0,
            [{"name": "TEST", "ssid": "TEST", "sae-password": "s3cretpass"}],
        )

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.list_device_vaps(device="FGT-01")

        assert "s3cretpass" not in repr(result)

    @pytest.mark.asyncio
    async def test_enterprise_refused_before_any_call(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # Enterprise modes need a radius server or user group, which this tool
        # does not wire up; creating the VAP anyway leaves an unusable SSID.
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_vap(
                device="FGT-01", name="TEST", ssid="TEST", security="wpa2-only-enterprise"
            )

        assert "error" in result
        assert "radius" in result["error"].lower()
        mock_fmg_instance.add.assert_not_called()

    @pytest.mark.asyncio
    async def test_wep_refused_without_claiming_it_needs_radius(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # wep64/wep128 are in the security enum but take a `key`, not radius.
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_vap(
                device="FGT-01", name="TEST", ssid="TEST", security="wep128"
            )

        assert "error" in result
        assert "radius" not in result["error"].lower()
        mock_fmg_instance.add.assert_not_called()

    @pytest.mark.asyncio
    async def test_open_needs_no_credential(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.add.return_value = (0, {"name": "TEST"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_vap(
                device="FGT-01", name="TEST", ssid="TEST", security="open"
            )

        assert result.get("success") is True
        data = mock_fmg_instance.add.call_args.kwargs["data"]
        assert "passphrase" not in data
        assert "sae-password" not in data


class TestDeleteDeviceVap:
    @pytest.mark.asyncio
    async def test_deletes_by_name(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.delete.return_value = (0, {})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.delete_device_vap(device="FGT-01", name="TEST")

        assert result.get("success") is True
        args, _ = mock_fmg_instance.delete.call_args
        assert args[0] == "/pm/config/device/FGT-01/vdom/root/wireless-controller/vap/TEST"


class TestAssignVapToWtpProfile:
    @pytest.mark.asyncio
    async def test_appends_vap_to_selected_radios(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # The radios carry the settings a real profile has. The first
        # version of this mock had only vap-all and vaps, so the
        # exact-equality asserts below passed whether or not the tool
        # preserved anything else: it could not catch the write dropping
        # band, channel and power.
        mock_fmg_instance.get.return_value = (
            0,
            {
                "name": "AP-profile",
                "radio-1": {
                    "vap-all": "tunnel",
                    "vaps": ["corp"],
                    "band": "802.11ax-5G",
                    "channel": ["36", "40"],
                    "power-level": 70,
                },
                "radio-2": {"vap-all": "tunnel", "band": "802.11ax-2G", "channel-bonding": "20MHz"},
            },
        )
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="TEST", switch_to_manual=True
            )

        assert result.get("success") is True
        args, kwargs = mock_fmg_instance.update.call_args
        assert args[0] == (
            "/pm/config/device/FGT-01/vdom/root/wireless-controller/wtp-profile/AP-profile"
        )
        data = kwargs["data"]
        assert data["radio-1"] == {
            "vap-all": "manual",
            "vaps": ["corp", "TEST"],
            "band": "802.11ax-5G",
            "channel": ["36", "40"],
            "power-level": 70,
        }
        assert data["radio-2"] == {
            "vap-all": "manual",
            "vaps": ["TEST"],
            "band": "802.11ax-2G",
            "channel-bonding": "20MHz",
        }

    @pytest.mark.asyncio
    async def test_radio_settings_are_not_reset_by_the_write(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """Assigning an SSID must not disturb how the radio transmits.

        This is a read-modify-write, and FortiManager replaces a nested
        object rather than merging into it, so writing back only the two
        keys the tool touches would reset band, channel and power to
        defaults, and the next install_device_settings would push that to
        a live AP. Its own test because the consequence is physical
        rather than a wrong value in a response.
        """
        radio = {
            "vap-all": "tunnel",
            "vaps": [],
            "band": "802.11ax-5G",
            "channel": ["149"],
            "power-level": 30,
            "mode": "ap",
        }
        mock_fmg_instance.get.return_value = (0, {"name": "AP-profile", "radio-1": dict(radio)})
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01",
                profile="AP-profile",
                vap="TEST",
                radios=[1],
                switch_to_manual=True,
            )

        written = mock_fmg_instance.update.call_args.kwargs["data"]["radio-1"]
        for key in ("band", "channel", "power-level", "mode"):
            assert written[key] == radio[key], f"{key} was dropped by the write"

    @pytest.mark.asyncio
    async def test_an_empty_read_does_not_invent_radios(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """An empty read is a read that told us nothing, not a bare profile.

        Continuing would build radio objects from scratch and write them,
        so a typo in the profile name would create configuration instead
        of failing.
        """
        mock_fmg_instance.get.return_value = (0, {})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="typo-profile", vap="TEST"
            )

        assert result.get("error_code") == "not_found"
        assert result.get("success") is not True
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_already_assigned_is_a_noop(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (
            0,
            {
                "name": "AP-profile",
                "radio-1": {"vap-all": "manual", "vaps": ["TEST"]},
                "radio-2": {"vap-all": "manual", "vaps": ["TEST"]},
            },
        )

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="TEST"
            )

        assert result.get("success") is True
        assert "already" in result["message"]
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_single_radio_selection(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (
            0,
            {"name": "AP-profile", "radio-1": {"vap-all": "tunnel"}, "radio-2": {}},
        )
        mock_fmg_instance.update.return_value = (0, {})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01",
                profile="AP-profile",
                vap="TEST",
                radios=[2],
                switch_to_manual=True,
            )

        assert result.get("success") is True
        data = mock_fmg_instance.update.call_args.kwargs["data"]
        assert "radio-1" not in data
        assert data["radio-2"] == {"vap-all": "manual", "vaps": ["TEST"]}

    @pytest.mark.asyncio
    async def test_rejects_unknown_radio(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="TEST", radios=[9]
            )

        assert "error" in result
        mock_fmg_instance.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_strips_readonly_keys_from_the_carried_through_radio(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """Same read-only-key bug as update_device_wtp_profile_radio: "oid"
        echoed back on write makes FortiManager reject the whole request.
        Confirmed live against the FGT-MCP-TEST-01 sandbox (2026-08-13)."""
        mock_fmg_instance.get.return_value = (
            0,
            {
                "name": "AP-profile",
                "radio-1": {"vap-all": "tunnel", "oid": 9187, "unset attrs": ["band"]},
            },
        )
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01",
                profile="AP-profile",
                vap="TEST",
                radios=[1],
                switch_to_manual=True,
            )

        assert result.get("success") is True
        data = mock_fmg_instance.update.call_args.kwargs["data"]
        assert "oid" not in data["radio-1"]
        assert "unset attrs" not in data["radio-1"]


MOCK_WTP_PROFILES = [
    {
        "name": "AP-profile",
        "radio-1": {"vap-all": "manual", "vaps": ["corp"], "band": "802.11ax-5G"},
        "radio-3": {"vap-all": "manual", "band": "802.11ax-6G", "channel-bonding": "160MHz"},
    }
]


class TestAssignVapToARadioThatIsNotManual:
    """A radio in tunnel or bridge mode broadcasts every SSID of that mode.

    Adding a VAP switches the radio to manual, where only the VAPs in its
    list are broadcast: every other SSID the radio was serving stops with the
    next install (#139 item 3). The tool refuses that unless the caller asks
    for it, because a warning in a result is too easy to miss.
    """

    async def _assign(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        profile: dict[str, Any],
        **kwargs: Any,
    ) -> dict[str, Any]:
        mock_fmg_instance.get.return_value = (0, {"name": "AP-profile", **profile})
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result: dict[str, Any] = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="TEST", **kwargs
            )
        return result

    @pytest.mark.asyncio
    @pytest.mark.parametrize("mode", ["tunnel", "bridge"])
    async def test_it_is_refused_and_nothing_is_written(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock, mode: str
    ) -> None:
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": {"vap-all": mode, "band": "802.11ax-5G"}},
            radios=[1],
        )

        assert result["error_code"] == "validation_error"
        assert "radio-1" in result["error"]
        assert mode in result["error"]
        assert "switch_to_manual" in result["error"]
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_radio_with_no_mode_stored_is_refused_too(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """The mode is not known to be manual, and FortiOS's default is tunnel."""
        result = await self._assign(
            mock_client, mock_fmg_instance, {"radio-1": {"band": "802.11ax-5G"}}, radios=[1]
        )

        assert result["error_code"] == "validation_error"
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_one_such_radio_refuses_the_whole_call(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """Not a partial write: the manual radio is not changed either."""
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {
                "radio-1": {"vap-all": "manual", "vaps": ["corp"]},
                "radio-2": {"vap-all": "tunnel"},
            },
        )

        assert result["error_code"] == "validation_error"
        assert "radio-2" in result["error"]
        assert "radio-1" not in result["error"]
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_asked_for_it_is_done_and_the_result_says_what_stops(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": {"vap-all": "tunnel", "vaps": ["corp"], "band": "802.11ax-5G"}},
            radios=[1],
            switch_to_manual=True,
        )

        assert result.get("success") is True
        data = mock_fmg_instance.update.call_args.kwargs["data"]
        assert data["radio-1"] == {
            "vap-all": "manual",
            "vaps": ["corp", "TEST"],
            "band": "802.11ax-5G",
        }
        assert "radio-1" in result["warning"]
        assert "tunnel" in result["warning"]

    @pytest.mark.asyncio
    async def test_a_manual_radio_needs_no_asking(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": {"vap-all": "manual", "vaps": ["corp"]}},
            radios=[1],
        )

        assert result.get("success") is True
        assert mock_fmg_instance.update.call_args.kwargs["data"]["radio-1"]["vaps"] == [
            "corp",
            "TEST",
        ]
        assert "warning" not in result

    @pytest.mark.asyncio
    async def test_asking_changes_nothing_for_a_manual_radio(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": {"vap-all": "manual", "vaps": ["corp"]}},
            radios=[1],
            switch_to_manual=True,
        )

        assert result.get("success") is True
        assert "warning" not in result


class TestTheRadioModeIsReadByName:
    """FortiManager returns an enum as an integer code unless the read asks
    for names ("verbose": 1), as channel-bonding was seen on live profiles.
    The mode check compared the stored value with "manual", so a radio whose
    mode came back as a code read as not manual. The codes below are made up:
    the tool must not depend on them."""

    async def _assign(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        coded: dict[str, Any],
        named: Any,
        **kwargs: Any,
    ) -> dict[str, Any]:
        def read(*_: Any, **__: Any) -> tuple[int, Any]:
            profile = named if mock_fmg_instance.verbose is True else coded
            return 0, ({"name": "AP-profile", **profile} if isinstance(profile, dict) else profile)

        mock_fmg_instance.verbose = False
        mock_fmg_instance.get.side_effect = read
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result: dict[str, Any] = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="TEST", **{"radios": [1], **kwargs}
            )
        return result

    @pytest.mark.asyncio
    async def test_a_manual_radio_stored_as_a_code_needs_no_asking(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": {"vap-all": 71, "vaps": ["corp"], "channel-bonding": 4}},
            {"radio-1": {"vap-all": "manual", "vaps": ["corp"], "channel-bonding": "20MHz"}},
        )

        assert result.get("success") is True
        assert "warning" not in result
        # The rest of the radio goes back as the plain read gave it.
        assert mock_fmg_instance.update.call_args.kwargs["data"]["radio-1"] == {
            "vap-all": "manual",
            "vaps": ["corp", "TEST"],
            "channel-bonding": 4,
        }

    @pytest.mark.asyncio
    async def test_a_tunnel_radio_stored_as_a_code_is_refused_by_name(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": {"vap-all": 72, "vaps": ["corp"]}},
            {"radio-1": {"vap-all": "tunnel", "vaps": ["corp"]}},
        )

        assert result["error_code"] == "validation_error"
        assert "vap-all 'tunnel'" in result["error"]
        assert "72" not in result["error"]
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_vap_already_on_a_manual_radio_stored_as_a_code_writes_nothing(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": {"vap-all": 71, "vaps": ["TEST"]}},
            {"radio-1": {"vap-all": "manual", "vaps": ["TEST"]}},
        )

        assert result.get("success") is True
        assert "already assigned" in result["message"]
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("switch_to_manual", [False, True])
    async def test_a_monitor_radio_is_refused_whatever_is_asked(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock, switch_to_manual: bool
    ) -> None:
        """A monitor radio stores no vap-all (seen on 8.0.2) and serves no SSID.

        Without the mode check it read as a tunnel radio: refused with the
        wrong reason, and with switch_to_manual written to as manual.
        """
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": {"mode": 3, "band": 1}},
            {"radio-1": {"mode": "monitor", "band": ["802.11ax-5G"]}},
            switch_to_manual=switch_to_manual,
        )

        assert result["error_code"] == "validation_error"
        assert "mode 'monitor'" in result["error"]
        assert "switch_to_manual" not in result["error"]
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("switch_to_manual", [False, True])
    @pytest.mark.parametrize(
        "plain", [{"mode": 3, "band": 1}, {"mode": "monitor", "band": 1}], ids=["code", "name"]
    )
    @pytest.mark.parametrize("named", [{}, []], ids=["left-out", "empty-reply"])
    async def test_a_radio_the_read_by_name_leaves_out_is_refused(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        named: Any,
        plain: dict[str, Any],
        switch_to_manual: bool,
    ) -> None:
        """The plain read holds the radio with its mode as a code, or as a name
        beside a code, and the read by name does not hold it. Its mode is then
        not known: it may be a monitor radio, which serves no SSID."""
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": plain},
            named,
            switch_to_manual=switch_to_manual,
        )

        assert result == {
            "error": "radio-1 of profile 'AP-profile' missing from the read by name: its "
            "mode could not be read by name, so whether it serves SSIDs is not known. "
            "Nothing was changed.",
            "error_code": "unexpected_response",
        }
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_radio_left_out_by_name_is_refused_with_no_mode_in_the_plain_read_too(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """A radio with no mode in the plain read counts as an AP radio. Left
        out of the read by name it is refused all the same: that read did not
        give the radio at all."""
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": {"vap-all": 72, "vaps": ["corp"]}},
            {},
            switch_to_manual=True,
        )

        assert result["error_code"] == "unexpected_response"
        assert result["error"].startswith(
            "radio-1 of profile 'AP-profile' missing from the read by name:"
        )
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_radio_in_neither_read_is_still_written(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """Pin today's known gap: radio-2 is absent from both reads but is
        still written. This preserves existing behaviour; it does not say
        that inventing the radio is wanted."""
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": {"mode": 1, "vap-all": 71, "vaps": ["corp"]}},
            {"radio-1": {"mode": "ap", "vap-all": "manual", "vaps": ["corp"]}},
            radios=[1, 2],
            switch_to_manual=True,
        )

        assert result.get("success") is True
        assert mock_fmg_instance.update.call_args.kwargs["data"] == {
            "radio-1": {"mode": 1, "vap-all": "manual", "vaps": ["corp", "TEST"]},
            "radio-2": {"vap-all": "manual", "vaps": ["TEST"]},
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize("switch_to_manual", [False, True])
    @pytest.mark.parametrize(
        "plain", [{"mode": 3, "band": 1}, {"mode": "monitor", "band": 1}], ids=["code", "name"]
    )
    @pytest.mark.parametrize(
        "named",
        [
            {"radio-1": {}},
            {"radio-1": {"band": ["802.11ax-5G"]}},
            {"radio-1": {"mode": None, "band": ["802.11ax-5G"]}},
            {"radio-1": {"vap-all": "manual", "vaps": ["corp"]}},
        ],
        ids=["empty", "no-mode", "mode-null", "no-mode-but-manual"],
    )
    async def test_a_radio_read_by_name_without_a_mode_is_refused(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        named: dict[str, Any],
        plain: dict[str, Any],
        switch_to_manual: bool,
    ) -> None:
        """The plain read holds a mode other than "ap" (a code, or a name
        beside a code), and the read by name gives the radio without one. It
        may be a monitor radio. It counted as an AP radio and was written to
        as manual: with switch_to_manual, or without it when the read by name
        kept vap-all manual."""
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": plain},
            named,
            switch_to_manual=switch_to_manual,
        )

        assert result == {
            "error": "radio-1 of profile 'AP-profile' without a mode in the read by name: "
            "its mode could not be read by name, so whether it serves SSIDs is not known. "
            "Nothing was changed.",
            "error_code": "unexpected_response",
        }
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("radios", "named", "error"),
        [
            (
                [1, 1],
                {},
                "radio-1 of profile 'AP-profile' missing from the read by name: its mode "
                "could not be read by name, so whether it serves SSIDs is not known. "
                "Nothing was changed.",
            ),
            (
                [2, 1, 2],
                {"radio-2": {"band": ["802.11ax-5G"]}},
                "radio-1, radio-2 of profile 'AP-profile' without a mode in the read by name: "
                "its mode could not be read by name, so whether it serves SSIDs is not known. "
                "Nothing was changed.",
            ),
        ],
        ids=["selected-twice", "left-out-and-without-a-mode"],
    )
    async def test_each_radio_not_read_by_name_is_named_once(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        radios: list[int],
        named: dict[str, Any],
        error: str,
    ) -> None:
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": {"mode": 3, "band": 1}, "radio-2": {"mode": 3, "band": 1}},
            named,
            radios=radios,
            switch_to_manual=True,
        )

        assert result == {"error": error, "error_code": "unexpected_response"}
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "radio_2",
        [None, {"band": ["802.11ax-5G"]}],
        ids=["radio-2-left-out", "radio-2-without-a-mode"],
    )
    async def test_a_monitor_radio_is_named_before_a_radio_not_read_by_name(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock, radio_2: Any
    ) -> None:
        """radio-1 is a monitor radio, read by name. radio-2 could not be read
        by name. The refusal says radio-1 is not an AP radio, whatever radio-2
        turns out to be."""
        named: dict[str, Any] = {"radio-1": {"mode": "monitor", "band": ["802.11ax-5G"]}}
        if radio_2 is not None:
            named["radio-2"] = radio_2
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": {"mode": 3, "band": 1}, "radio-2": {"mode": 3, "band": 1}},
            named,
            radios=[1, 2],
            switch_to_manual=True,
        )

        assert result["error_code"] == "validation_error"
        assert result["error"].startswith(
            "radio-1 (mode 'monitor') of profile 'AP-profile' not an AP radio"
        )
        assert "radio-2" not in result["error"]
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_not_manual_radio_is_named_before_a_radio_without_a_mode_by_name(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """radio-1 is known to be in tunnel mode. radio-2 has no mode by
        name. The more specific tunnel-mode refusal names radio-1 first."""
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {
                "radio-1": {"mode": 1, "vap-all": 72, "band": 1},
                "radio-2": {"mode": 3, "vap-all": 71, "band": 1},
            },
            {
                "radio-1": {
                    "mode": "ap",
                    "vap-all": "tunnel",
                    "band": ["802.11ax-5G"],
                },
                "radio-2": {"vap-all": "manual", "band": ["802.11ax-5G"]},
            },
            radios=[1, 2],
        )

        assert result["error_code"] == "validation_error"
        assert result["error"].startswith(
            "radio-1 (vap-all 'tunnel') of profile 'AP-profile' not in manual mode"
        )
        assert "radio-2" not in result["error"]
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_six_ghz_refusal_is_named_before_a_radio_without_a_mode_by_name(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """radio-1 is 6 GHz and the VAP is WPA2. radio-2 has no mode by
        name. The more specific WPA2 refusal names radio-1 first."""
        coded = {
            "radio-1": {"mode": 1, "vap-all": 71, "band": 1},
            "radio-2": {"mode": 3, "vap-all": 71, "band": 1},
        }
        named = {
            "radio-1": {
                "mode": "ap",
                "vap-all": "manual",
                "band": ["802.11ax-6G"],
            },
            "radio-2": {"vap-all": "manual", "band": ["802.11ax-6G"]},
        }

        def read(url: str, **_: Any) -> tuple[int, dict[str, Any]]:
            if "/wireless-controller/vap/TEST" in url:
                return 0, {"name": "TEST", "security": "wpa2-only-personal"}
            profile = named if mock_fmg_instance.verbose is True else coded
            return 0, {"name": "AP-profile", **profile}

        mock_fmg_instance.verbose = False
        mock_fmg_instance.get.side_effect = read
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01",
                profile="AP-profile",
                vap="TEST",
                radios=[1, 2],
            )

        assert result["error_code"] == "validation_error"
        assert "wpa2-only-personal" in result["error"]
        assert "radio(s) [1]" in result["error"]
        assert "radio-2" not in result["error"]
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "coded",
        [
            {"radio-1": {"vap-all": 72, "vaps": ["corp"]}},
            {"radio-1": {"mode": "ap", "vap-all": 72, "vaps": ["corp"]}},
        ],
        ids=["no-mode-in-either-read", "ap-in-the-plain-read"],
    )
    async def test_an_ap_radio_without_a_mode_by_name_is_still_switched_when_asked(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock, coded: dict[str, Any]
    ) -> None:
        """A radio with no mode in the plain read is an AP radio (the
        default), and so is one the plain read calls "ap". Neither needs its
        mode from the read by name."""
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            coded,
            {"radio-1": {"vap-all": "tunnel", "vaps": ["corp"]}},
            switch_to_manual=True,
        )

        assert result.get("success") is True
        assert mock_fmg_instance.update.call_args.kwargs["data"]["radio-1"] == {
            **coded["radio-1"],
            "vap-all": "manual",
            "vaps": ["corp", "TEST"],
        }

    @pytest.mark.asyncio
    async def test_the_switch_names_what_the_radio_broadcasts_afterwards(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """A list stored on a tunnel radio goes live again with the switch."""
        result = await self._assign(
            mock_client,
            mock_fmg_instance,
            {"radio-1": {"mode": 1, "vap-all": 72, "vaps": ["old-guest"]}},
            {"radio-1": {"mode": "ap", "vap-all": "tunnel", "vaps": ["old-guest"]}},
            switch_to_manual=True,
        )

        assert result.get("success") is True
        assert "radio-1: old-guest, TEST" in result["warning"]
        assert mock_fmg_instance.update.call_args.kwargs["data"]["radio-1"]["vaps"] == [
            "old-guest",
            "TEST",
        ]


class TestTheSixGhzGuardReadsNames:
    """On FortiManager 8.0.2 a plain read returns a radio's band as a bit mask
    and a VAP's security as a code; by name the band is a list with one entry
    per standard (["802.11ax-6G", "802.11be-6G"]). The guard read neither, so
    it never fired. Codes here are made up; the names are the 8.0.2 ones."""

    CODED = {"radio-3": {"mode": 1, "vap-all": 4, "band": 136314880}}
    NAMED = {"radio-3": {"mode": "ap", "vap-all": "manual", "band": ["802.11ax-6G", "802.11be-6G"]}}

    async def _assign(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        security_by_name: str,
    ) -> dict[str, Any]:
        def read(url: str, *_: Any, **__: Any) -> tuple[int, dict[str, Any]]:
            by_name = mock_fmg_instance.verbose is True
            if "/wireless-controller/vap/" in url:
                return 0, {"name": "guest", "security": security_by_name if by_name else 23}
            return 0, {"name": "AP-profile", **(self.NAMED if by_name else self.CODED)}

        mock_fmg_instance.verbose = False
        mock_fmg_instance.get.side_effect = read
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result: dict[str, Any] = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="guest", radios=[3]
            )
        return result

    @pytest.mark.asyncio
    async def test_a_wpa2_vap_on_a_6ghz_radio_read_as_codes_is_refused(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        result = await self._assign(mock_client, mock_fmg_instance, "wpa2-only-personal")

        assert result.get("error_code") == "validation_error"
        assert "wpa2-only-personal" in result["error"]
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_wpa3_vap_on_a_6ghz_radio_read_as_codes_is_staged(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        result = await self._assign(mock_client, mock_fmg_instance, "wpa3-sae")

        assert result.get("success") is True
        assert "warning" not in result

    @pytest.mark.parametrize(
        ("band", "six"),
        [
            ("802.11ax-6G", True),
            (["802.11ax-6G"], True),
            (["802.11ax-6G", "802.11be-6G"], True),
            (["802.11a", "802.11n-5G", "802.11ac-5G", "802.11ax-5G", "802.11be-5G"], False),
            (["802.11g", "802.11n-2G"], False),
            (136314880, False),
            (None, False),
        ],
        ids=["7.2-string", "one-item", "8.0-list", "5g-list", "2g-list", "code", "absent"],
    )
    def test_a_band_is_six_ghz_by_name_in_every_shape(self, band: Any, six: bool) -> None:
        assert device_config_tools._is_six_ghz({"band": band}) is six


class TestListDeviceWtpProfiles:
    @pytest.mark.asyncio
    async def test_lists_profiles(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (0, MOCK_WTP_PROFILES)

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.list_device_wtp_profiles(device="FGT-01")

        args, _ = mock_fmg_instance.get.call_args
        assert args[0] == "/pm/config/device/FGT-01/vdom/root/wireless-controller/wtp-profile"
        assert result["count"] == 1
        assert result["profiles"] == MOCK_WTP_PROFILES


class TestGetDeviceWtpProfile:
    @pytest.mark.asyncio
    async def test_returns_the_stored_profile(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (0, MOCK_WTP_PROFILES[0])

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.get_device_wtp_profile(
                device="FGT-01", profile="AP-profile"
            )

        args, _ = mock_fmg_instance.get.call_args
        assert args[0] == (
            "/pm/config/device/FGT-01/vdom/root/wireless-controller/wtp-profile/AP-profile"
        )
        assert result["profile"] == MOCK_WTP_PROFILES[0]

    @pytest.mark.asyncio
    async def test_empty_read_is_not_found(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (0, {})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.get_device_wtp_profile(
                device="FGT-01", profile="typo-profile"
            )

        assert result.get("error_code") == "not_found"


class TestUpdateDeviceWtpProfileRadio:
    @pytest.mark.asyncio
    async def test_pins_a_single_channel_on_radio_1(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """radio-1/2 (2.4/5GHz) genuinely are a single-element pin -- no
        member-list expansion applies outside radio-3."""
        mock_fmg_instance.get.return_value = (
            0,
            {
                "name": "AP-profile",
                "radio-1": {
                    "vap-all": "manual",
                    "vaps": ["corp"],
                    "band": "802.11ax-2G",
                    "channel-bonding": "20MHz",
                    "power-level": 50,
                },
            },
        )
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=1, channel=[6]
            )

        assert result.get("success") is True
        data = mock_fmg_instance.update.call_args.kwargs["data"]
        assert data["radio-1"] == {
            "vap-all": "manual",
            "vaps": ["corp"],
            "band": "802.11ax-2G",
            "channel-bonding": "20MHz",
            "power-level": 50,
            "channel": ["6"],
        }

    @pytest.mark.asyncio
    async def test_the_write_payload_carries_only_the_target_radio(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """Pinning one radio must not write the whole profile back.

        test_pins_a_single_channel_on_radio_1 proves the target radio keeps
        the fields it already had, but says nothing about what else rides
        along in the payload. A read-modify-write that sent
        `{**stored, key: updated_radio}` would carry the correct target
        radio and still rewrite the sibling radios and the profile's own
        top-level fields on every channel pin. Measured: that mutation
        leaves the rest of this file green and fails only here.
        """
        mock_fmg_instance.get.return_value = (
            0,
            {
                "name": "AP-profile",
                "comment": "site A",
                "radio-1": {"vap-all": "manual", "band": "802.11ax-2G"},
                "radio-2": {"vap-all": "manual", "band": "802.11ax-5G", "power-level": 70},
                "radio-3": {"vap-all": "manual", "band": "802.11ax-6G"},
            },
        )
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=2, channel=[36]
            )

        assert result.get("success") is True
        data = mock_fmg_instance.update.call_args.kwargs["data"]
        assert set(data) == {"radio-2"}

    @pytest.mark.asyncio
    async def test_strips_readonly_keys_from_the_carried_through_radio(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """ "oid" and "unset attrs" are read-only bookkeeping the API injects
        on GET. Confirmed live against the FGT-MCP-TEST-01 sandbox
        (2026-08-13): echoing "oid" back on write makes FortiManager reject
        the ENTIRE request with a generic "data is invalid for the selected
        URL" error, on every radio -- not just radio-3. Before this fix,
        update_device_wtp_profile_radio always carried the raw GET dict
        through verbatim, so it could never succeed against a real device.
        """
        mock_fmg_instance.get.return_value = (
            0,
            {
                "name": "AP-profile",
                "radio-1": {
                    "vap-all": "manual",
                    "band": "802.11ax-2G",
                    "oid": 9187,
                    "unset attrs": ["band"],
                },
            },
        )
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=1, channel=[6]
            )

        assert result.get("success") is True
        data = mock_fmg_instance.update.call_args.kwargs["data"]
        assert "oid" not in data["radio-1"]
        assert "unset attrs" not in data["radio-1"]
        assert data["radio-1"]["vap-all"] == "manual"
        assert data["radio-1"]["band"] == "802.11ax-2G"

    @pytest.mark.asyncio
    async def test_expands_a_6ghz_wide_channel_label_to_its_member_channels(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """A 6GHz radio-3 channel at bonding widths above 20MHz is stored by
        FortiOS as the full list of member 20MHz sub-channels, not a single
        wide-channel label. Confirmed live against myfw01's FAP23JK-AP1
        wtp-profile (2026-08-13): a working 160MHz pin to channel 15 is
        `channel: ["1","5","9","13","17","21","25","29"]`. FortiManager's
        device-DB write does NOT reject a single-element `["15"]` at 160MHz
        bonding (confirmed on the FGT-MCP-TEST-01 sandbox) -- it silently
        accepts it, which is worse than a loud failure: a caller following
        the pre-fix docstring's advice ("pass [15] to pin one channel")
        would get a config that looks like it worked and doesn't match
        anything a real AP considers channel 15 at 160MHz.
        """
        mock_fmg_instance.get.return_value = (
            0,
            {
                "name": "AP-profile",
                "radio-3": {
                    "vap-all": "manual",
                    "vaps": ["corp-6g"],
                    "band": "802.11ax-6G",
                    "channel-bonding": "160MHz",
                    "power-level": 50,
                },
            },
        )
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=3, channel=[15]
            )

        assert result.get("success") is True
        args, kwargs = mock_fmg_instance.update.call_args
        assert args[0] == (
            "/pm/config/device/FGT-01/vdom/root/wireless-controller/wtp-profile/AP-profile"
        )
        data = kwargs["data"]
        # channel-bonding, vaps, band, power-level: everything not touched
        # must survive the write untouched, per assign_vap_to_wtp_profile's
        # read-modify-write discipline.
        assert data["radio-3"] == {
            "vap-all": "manual",
            "vaps": ["corp-6g"],
            "band": "802.11ax-6G",
            "channel-bonding": "160MHz",
            "power-level": 50,
            "channel": ["1", "5", "9", "13", "17", "21", "25", "29"],
        }

    @pytest.mark.asyncio
    async def test_expands_a_second_6ghz_wide_channel_label(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """Channel 47 at 160MHz, verified against myfw01's FAP23JK-AP2."""
        mock_fmg_instance.get.return_value = (
            0,
            {"name": "AP-profile", "radio-3": {"channel-bonding": "160MHz"}},
        )
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=3, channel=[47]
            )

        assert result.get("success") is True
        data = mock_fmg_instance.update.call_args.kwargs["data"]
        assert data["radio-3"]["channel"] == ["33", "37", "41", "45", "49", "53", "57", "61"]

    @pytest.mark.asyncio
    async def test_accepts_an_explicit_member_channel_list_for_radio_3(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """A caller who already knows the member list can pass it directly
        instead of the wide-channel label; it must pass through untouched."""
        mock_fmg_instance.get.return_value = (
            0,
            {"name": "AP-profile", "radio-3": {"channel-bonding": "160MHz"}},
        )
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01",
                profile="AP-profile",
                radio=3,
                channel=[1, 5, 9, 13, 17, 21, 25, 29],
            )

        assert result.get("success") is True
        data = mock_fmg_instance.update.call_args.kwargs["data"]
        assert data["radio-3"]["channel"] == ["1", "5", "9", "13", "17", "21", "25", "29"]

    @pytest.mark.asyncio
    async def test_rejects_a_misaligned_6ghz_wide_channel_label(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """5 is a valid 20MHz channel but not a valid 160MHz-wide center --
        must be rejected rather than silently written wrong (see
        test_expands_a_6ghz_wide_channel_label_to_its_member_channels for
        why silent is the failure mode being guarded against here)."""
        mock_fmg_instance.get.return_value = (
            0,
            {"name": "AP-profile", "radio-3": {"channel-bonding": "160MHz"}},
        )

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=3, channel=[5]
            )

        assert "error" in result
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_rejects_a_wrong_length_member_list_for_radio_3(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (
            0,
            {"name": "AP-profile", "radio-3": {"channel-bonding": "160MHz"}},
        )

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=3, channel=[1, 5, 9]
            )

        assert "error" in result
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_expands_a_wide_channel_label_when_existing_bonding_is_the_device_db_int_form(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """channel-bonding comes back from a live GET as the device-DB
        integer code, not the human string -- confirmed live against
        myfw01's FAP23JK-AP1/AP2 radio-3 (2026-08-21): both report
        "channel-bonding": 5 (int), never the "160MHz" string, whenever
        only `channel` is passed and channel_bonding is left unset,
        effective_bonding is read straight from this int. Every other test
        in this class hard-codes the string form in the mocked GET, so
        this path -- the one every real read actually takes -- had no
        coverage (issue #76, gap 1)."""
        mock_fmg_instance.get.return_value = (
            0,
            {"name": "AP-profile", "radio-3": {"channel-bonding": 5}},
        )
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=3, channel=[15]
            )

        assert result.get("success") is True
        data = mock_fmg_instance.update.call_args.kwargs["data"]
        assert data["radio-3"]["channel"] == ["1", "5", "9", "13", "17", "21", "25", "29"]
        # The int form is carried through untouched -- only `channel` was
        # asked for, so channel-bonding isn't touched or reformatted.
        assert data["radio-3"]["channel-bonding"] == 5

    @pytest.mark.asyncio
    async def test_rejects_a_wide_channel_label_that_fails_alignment_but_not_the_lower_bound(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """test_rejects_a_misaligned_6ghz_wide_channel_label uses label 5,
        which fails via `first < 1` (5 - 14 = -9) and never reaches the
        `(first - 1) % (4 * n) != 0` alignment check on the next line.
        Label 17 computes first = 17 - 14 = 3, which clears the lower
        bound (3 >= 1) but fails alignment (3 - 1 = 2, 2 % 32 != 0) --
        removing the alignment check leaves the whole suite green because
        nothing else exercises it (issue #76, gap 2)."""
        mock_fmg_instance.get.return_value = (
            0,
            {"name": "AP-profile", "radio-3": {"channel-bonding": "160MHz"}},
        )

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=3, channel=[17]
            )

        assert "error" in result
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_radio_3_reads_the_incoming_bonding_not_the_stale_existing_value(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """channel and channel_bonding arriving together on radio-3 is
        never exercised anywhere else in this class -- every wide-channel
        test above relies solely on the profile's already-stored
        channel-bonding. effective_bonding must prefer the value arriving
        in this same call over the stale one already on the profile: a
        caller widening from 80MHz to 160MHz in one call, passing both
        channel=[47] and channel_bonding="160MHz", must have the label
        expanded against 160MHz, not against the 80MHz still sitting in
        the read (issue #76, gap 3)."""
        mock_fmg_instance.get.return_value = (
            0,
            {"name": "AP-profile", "radio-3": {"channel-bonding": "80MHz"}},
        )
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01",
                profile="AP-profile",
                radio=3,
                channel=[47],
                channel_bonding="160MHz",
            )

        assert result.get("success") is True
        data = mock_fmg_instance.update.call_args.kwargs["data"]
        assert data["radio-3"]["channel"] == ["33", "37", "41", "45", "49", "53", "57", "61"]
        assert data["radio-3"]["channel-bonding"] == "160MHz"

    @pytest.mark.asyncio
    async def test_radio_3_at_20mhz_bonding_is_a_plain_single_pin(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """No expansion logic kicks in below 40MHz -- radio-3 at 20MHz
        bonding behaves like radio-1/2's plain single-channel pin."""
        mock_fmg_instance.get.return_value = (
            0,
            {"name": "AP-profile", "radio-3": {"channel-bonding": "20MHz"}},
        )
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=3, channel=[37]
            )

        assert result.get("success") is True
        data = mock_fmg_instance.update.call_args.kwargs["data"]
        assert data["radio-3"]["channel"] == ["37"]

    @pytest.mark.asyncio
    async def test_updates_channel_bonding_only(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (
            0,
            {"name": "AP-profile", "radio-1": {"vap-all": "manual", "channel": ["36"]}},
        )
        mock_fmg_instance.update.return_value = (0, {})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=1, channel_bonding="80MHz"
            )

        assert result.get("success") is True
        data = mock_fmg_instance.update.call_args.kwargs["data"]
        assert data["radio-1"] == {
            "vap-all": "manual",
            "channel": ["36"],
            "channel-bonding": "80MHz",
        }

    @pytest.mark.asyncio
    async def test_rejects_unknown_radio(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=9, channel=[15]
            )

        assert "error" in result
        mock_fmg_instance.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_rejects_unknown_channel_bonding(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=1, channel_bonding="320MHz"
            )

        assert "error" in result
        mock_fmg_instance.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_no_fields_is_an_error(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=1
            )

        assert "error" in result
        mock_fmg_instance.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_an_empty_read_does_not_invent_radios(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (0, {})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="typo-profile", radio=1, channel=[36]
            )

        assert result.get("error_code") == "not_found"
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_missing_radio_on_profile_is_not_found(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (0, {"name": "AP-profile", "radio-1": {}})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp_profile_radio(
                device="FGT-01", profile="AP-profile", radio=2, channel=[36]
            )

        assert result.get("error_code") == "not_found"
        mock_fmg_instance.update.assert_not_called()


MOCK_WTPS = [
    {
        "wtp-id": "FP231FTF24000123",
        "name": "ap-hallway",
        "wtp-profile": "AP-profile-5g6g",
        "admin": "enable",
    },
]


class TestListDeviceWtps:
    @pytest.mark.asyncio
    async def test_lists_wtps(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (0, MOCK_WTPS)

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.list_device_wtps(device="FGT-01")

        args, _ = mock_fmg_instance.get.call_args
        assert args[0] == "/pm/config/device/FGT-01/vdom/root/wireless-controller/wtp"
        assert result["count"] == 1
        assert result["wtps"] == MOCK_WTPS


class TestGetDeviceWtp:
    @pytest.mark.asyncio
    async def test_returns_the_stored_wtp(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (0, MOCK_WTPS[0])

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.get_device_wtp(
                device="FGT-01", wtp_id="FP231FTF24000123"
            )

        args, _ = mock_fmg_instance.get.call_args
        assert args[0] == (
            "/pm/config/device/FGT-01/vdom/root/wireless-controller/wtp/FP231FTF24000123"
        )
        assert result["wtp"] == MOCK_WTPS[0]

    @pytest.mark.asyncio
    async def test_empty_read_is_not_found(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (0, {})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.get_device_wtp(
                device="FGT-01", wtp_id="FP231FTF24000123"
            )

        assert result.get("error_code") == "not_found"

    @pytest.mark.asyncio
    async def test_rejects_a_non_serial_wtp_id(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.get_device_wtp(
                device="FGT-01", wtp_id="not-a-serial"
            )

        assert "error" in result
        mock_fmg_instance.get.assert_not_called()


class TestCreateDeviceWtp:
    @pytest.mark.asyncio
    async def test_registers_a_managed_ap(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.add.return_value = (0, {"wtp-id": "FP231FTF24000123"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_wtp(
                device="FGT-01",
                wtp_id="fp231ftf24000123",
                wtp_profile="AP-profile-5g6g",
                name="ap-hallway",
                location="hallway",
            )

        assert result.get("success") is True
        args, kwargs = mock_fmg_instance.add.call_args
        assert args[0] == "/pm/config/device/FGT-01/vdom/root/wireless-controller/wtp"
        data = kwargs["data"]
        assert data == {
            "wtp-id": "FP231FTF24000123",
            "wtp-profile": "AP-profile-5g6g",
            "admin": "discovered",
            "name": "ap-hallway",
            "location": "hallway",
        }

    @pytest.mark.asyncio
    async def test_rejects_unknown_admin_state(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_wtp(
                device="FGT-01",
                wtp_id="FP231FTF24000123",
                wtp_profile="AP-profile",
                admin="authorized",
            )

        assert "error" in result
        mock_fmg_instance.add.assert_not_called()


class TestUpdateDeviceWtp:
    @pytest.mark.asyncio
    async def test_updates_only_provided_fields(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.update.return_value = (0, {"wtp-id": "FP231FTF24000123"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp(
                device="FGT-01", wtp_id="FP231FTF24000123", admin="enable"
            )

        assert result.get("success") is True
        args, kwargs = mock_fmg_instance.update.call_args
        assert args[0] == (
            "/pm/config/device/FGT-01/vdom/root/wireless-controller/wtp/FP231FTF24000123"
        )
        assert kwargs["data"] == {"admin": "enable"}

    @pytest.mark.asyncio
    async def test_no_fields_is_an_error(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.update_device_wtp(
                device="FGT-01", wtp_id="FP231FTF24000123"
            )

        assert "error" in result
        mock_fmg_instance.update.assert_not_called()


class TestDeleteDeviceWtp:
    @pytest.mark.asyncio
    async def test_deletes_by_wtp_id(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.delete.return_value = (0, {})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.delete_device_wtp(
                device="FGT-01", wtp_id="FP231FTF24000123"
            )

        assert result.get("success") is True
        args, _ = mock_fmg_instance.delete.call_args
        assert args[0] == (
            "/pm/config/device/FGT-01/vdom/root/wireless-controller/wtp/FP231FTF24000123"
        )


class TestThePruneWarningCannotBeForgotten:
    """create_device_wtp documents that FortiManager prunes a wtp-profile no
    wtp entry references, which is why registering the AP is required at all.
    The two tools that can put a profile back into that state have to say so
    too. A docstring is the whole tool description an MCP caller ever sees,
    so leaving the warning off one of them is how a caller reproduces the
    bug wtp registration was added to prevent (#57).
    """

    def test_the_wtp_registration_tools_keep_the_prune_warning(self) -> None:
        # create_device_wtp is in the loop because the other two point at it
        # rather than restating the mechanism. Drop its paragraph and both
        # cross-references dangle while their own warnings still read fine.
        for tool_name in ("create_device_wtp", "update_device_wtp", "delete_device_wtp"):
            doc = getattr(device_config_tools, tool_name).__doc__ or ""
            assert "prune" in doc.lower(), (
                f"device_config_tools.{tool_name} changes which wtp-profile a wtp "
                "entry references, but says nothing about FortiManager pruning a "
                "profile no entry references on install. create_device_wtp carries "
                "the explanation; the other two warn and point back at it"
            )


class TestDynamicModeResolution:
    """The new module must be reachable through the dynamic-mode allowlist."""

    @pytest.mark.asyncio
    async def test_execute_resolves_device_config_tool(self) -> None:
        from fortimanager_mcp import server

        class _Collector:
            def __init__(self) -> None:
                self.fns: dict = {}

            def tool(self):
                def decorator(fn):
                    self.fns[fn.__name__] = fn
                    return fn

                return decorator

        collector = _Collector()
        server.register_dynamic_tools(collector)

        result = await collector.fns["execute_fortimanager_tool"]("list_device_dhcp_servers")
        assert "not found" not in str(result.get("error", ""))

    @pytest.mark.asyncio
    async def test_discovery_finds_device_config_category(self) -> None:
        from fortimanager_mcp import server

        class _Collector:
            def __init__(self) -> None:
                self.fns: dict = {}

            def tool(self):
                def decorator(fn):
                    self.fns[fn.__name__] = fn
                    return fn

                return decorator

        collector = _Collector()
        server.register_dynamic_tools(collector)

        result = await collector.fns["find_fortimanager_tool"]("vap")
        assert result["found"] is True
        assert any(t["name"] == "create_device_vap" for t in result["tools"])
        assert any(t["category"] == "device_config" for t in result["tools"])

    @pytest.mark.asyncio
    async def test_execute_resolves_wtp_tool(self) -> None:
        from fortimanager_mcp import server

        class _Collector:
            def __init__(self) -> None:
                self.fns: dict = {}

            def tool(self):
                def decorator(fn):
                    self.fns[fn.__name__] = fn
                    return fn

                return decorator

        collector = _Collector()
        server.register_dynamic_tools(collector)

        result = await collector.fns["execute_fortimanager_tool"]("update_device_wtp_profile_radio")
        assert "not found" not in str(result.get("error", ""))

    @pytest.mark.asyncio
    async def test_discovery_finds_wtp_tools(self) -> None:
        from fortimanager_mcp import server

        class _Collector:
            def __init__(self) -> None:
                self.fns: dict = {}

            def tool(self):
                def decorator(fn):
                    self.fns[fn.__name__] = fn
                    return fn

                return decorator

        collector = _Collector()
        server.register_dynamic_tools(collector)

        result = await collector.fns["find_fortimanager_tool"]("wtp")
        assert result["found"] is True
        names = {t["name"] for t in result["tools"]}
        assert "list_device_wtps" in names
        assert "update_device_wtp_profile_radio" in names


class TestVdomIsValidatedOnEveryWritePath:
    """The vdom reaches a URL path segment, so it has to be validated.

    `device`, `name` and `interface` were validated from the start; `vdom`
    was the one caller-supplied value that went straight into
    `/pm/config/device/{device}/vdom/{vdom}/...` unchecked, on tools that
    write. The sibling SD-WAN reader already validated it
    (sdwan_tools.py), so this is the module agreeing with the rest of the
    repo rather than a new rule.
    """

    #: Minimal valid arguments per vdom-taking tool. Discovered by
    #: signature below, so a new tool that forgets to validate vdom fails
    #: this class rather than shipping: it either appears here or the
    #: coverage test names it as unlisted.
    TOOL_ARGS = {
        "create_device_interface": {"name": "vlan15", "parent": "internal", "vlanid": 15},
        "create_device_dhcp_server": {
            "interface": "vlan15",
            "start_ip": "192.0.2.10",
            "end_ip": "192.0.2.50",
            "netmask": "255.255.255.0",
        },
        "update_device_dhcp_server": {"dhcp_server_id": 1, "netmask": "255.255.255.0"},
        "delete_device_dhcp_server": {"dhcp_server_id": 1},
        "list_device_dhcp_servers": {},
        "create_device_vap": {"name": "TEST", "ssid": "corp", "security": "open"},
        "delete_device_vap": {"name": "TEST"},
        "list_device_vaps": {},
        "assign_vap_to_wtp_profile": {"profile": "AP-profile", "vap": "TEST"},
        "list_device_wtp_profiles": {},
        "get_device_wtp_profile": {"profile": "AP-profile"},
        "update_device_wtp_profile_radio": {"profile": "AP-profile", "radio": 1, "channel": [36]},
        "list_device_wtps": {},
        "get_device_wtp": {"wtp_id": "FP231FTF24000123"},
        "create_device_wtp": {"wtp_id": "FP231FTF24000123", "wtp_profile": "AP-profile"},
        "update_device_wtp": {"wtp_id": "FP231FTF24000123", "name": "ap-1"},
        "delete_device_wtp": {"wtp_id": "FP231FTF24000123"},
        "create_device_sniffer": {"interface": "port1"},
        "create_device_on_demand_sniffer": {"name": "TEST-ODS", "interface": "port1"},
    }

    def test_every_vdom_taking_tool_is_listed(self) -> None:
        """The list above must not drift behind the module."""
        import inspect

        found = {
            n
            for n in dir(device_config_tools)
            if not n.startswith("_")
            and inspect.iscoroutinefunction(getattr(device_config_tools, n))
            and "vdom" in inspect.signature(getattr(device_config_tools, n)).parameters
        }
        assert found == set(self.TOOL_ARGS), (
            "a vdom-taking tool is not covered by the refusal test below; "
            f"unlisted: {sorted(found - set(self.TOOL_ARGS))}"
        )

    @pytest.mark.parametrize("tool_name", sorted(TOOL_ARGS))
    @pytest.mark.parametrize(
        "bad_vdom",
        ["root/global/system/admin", "../../sys/status", "root/../global", "a" * 100],
    )
    @pytest.mark.asyncio
    async def test_a_path_bearing_vdom_is_refused_before_any_call(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        tool_name: str,
        bad_vdom: str,
    ) -> None:
        tool = getattr(device_config_tools, tool_name)

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await tool(device="FGT-01", vdom=bad_vdom, **self.TOOL_ARGS[tool_name])

        assert "error" in result, f"{tool_name} accepted vdom={bad_vdom!r}"
        assert result.get("success") is not True
        for call in ("add", "set", "update", "delete", "get"):
            getattr(mock_fmg_instance, call).assert_not_called()

    @pytest.mark.asyncio
    async def test_an_ordinary_vdom_still_works(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        """Negative control: the guard must not refuse a normal vdom."""
        mock_fmg_instance.add.return_value = (0, {"id": 1})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_dhcp_server(
                device="FGT-01",
                interface="vlan15",
                start_ip="192.0.2.10",
                end_ip="192.0.2.50",
                netmask="255.255.255.0",
                vdom="root",
            )

        assert result.get("success") is True


class TestCredentialSanitizerRecurses:
    """A sanitizer that depends on the shape it is handed is one response
    format away from leaking."""

    def test_a_nested_credential_is_stripped(self) -> None:
        nested = {"data": {"name": "TEST", "passphrase": "s3cretpass"}}

        out = device_config_tools._sanitize_vap_result(nested)

        assert "s3cretpass" not in repr(out)
        assert out["data"]["name"] == "TEST"

    def test_a_credential_inside_a_list_of_dicts_is_stripped(self) -> None:
        nested = {"results": [{"name": "A", "sae-password": "s3cretpass"}]}

        out = device_config_tools._sanitize_vap_result(nested)

        assert "s3cretpass" not in repr(out)
        assert out["results"][0]["name"] == "A"

    def test_the_flat_shape_still_works(self) -> None:
        """Negative control: today's actual echo shape."""
        out = device_config_tools._sanitize_vap_result(
            {"name": "TEST", "passphrase": "s3cretpass", "ssid": "corp"}
        )

        assert out == {"name": "TEST", "ssid": "corp"}


#: A wtp-profile record shaped like the live read confirmed on the
#: mcp-dev-test sandbox (FGT-MCP-TEST-01): login-passwd-change enabled with
#: an ENC-blob login-passwd, plus the sibling credential fields found via
#: the same schema dump, including one nested under a radio sub-object.
#: Values here are invented; no credential from any estate appears.
SECRET_ENC_BLOB = ["ENC", "not-a-real-enc-blob"]

WTP_PROFILE_WITH_CREDENTIALS = {
    "name": "AP-profile",
    "login-passwd-change": 1,
    "login-passwd": SECRET_ENC_BLOB,
    "apcfg-auto-cert-est-http-password": SECRET_ENC_BLOB,
    "apcfg-auto-cert-scep-password": SECRET_ENC_BLOB,
    "apcfg-mesh-passwd": SECRET_ENC_BLOB,
    "wan-port-auth-password": SECRET_ENC_BLOB,
    "radio-1": {
        "band": "802.11ax-5G",
        "sam-private-key-password": SECRET_ENC_BLOB,
    },
}

WTP_WITH_CREDENTIAL = {
    "wtp-id": "FP231FTF24000123",
    "name": "ap-hallway",
    "wtp-profile": "AP-profile",
    "override-login-passwd-change": 1,
    "login-passwd-change": 1,
    "login-passwd": SECRET_ENC_BLOB,
}


class TestNoWtpReadPathReturnsTheCredential:
    """The review that found this: both wireless-controller.wtp-profile and
    wireless-controller.wtp can carry login-passwd (the FortiAP admin
    password) whenever login-passwd-change is enabled. Confirmed live
    against the mcp-dev-test sandbox (FGT-MCP-TEST-01): FMG echoes it back
    as an ENC-prefixed blob on every read, the same shape adm_pass had
    before the dvmdb-device fix. The sibling fields here were found
    alongside it via the same schema dump.
    """

    @pytest.mark.asyncio
    async def test_list_device_wtp_profiles(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (0, [dict(WTP_PROFILE_WITH_CREDENTIALS)])

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.list_device_wtp_profiles(device="FGT-01")

        assert "not-a-real-enc-blob" not in repr(result)
        assert result["profiles"][0]["name"] == "AP-profile"
        assert result["profiles"][0]["radio-1"]["band"] == "802.11ax-5G"

    @pytest.mark.asyncio
    async def test_get_device_wtp_profile(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (0, dict(WTP_PROFILE_WITH_CREDENTIALS))

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.get_device_wtp_profile(
                device="FGT-01", profile="AP-profile"
            )

        assert "not-a-real-enc-blob" not in repr(result)
        assert result["profile"]["name"] == "AP-profile"
        # login-passwd-change (the enable/disable flag) is not a credential
        # and must survive -- only the password value itself is stripped.
        assert result["profile"]["login-passwd-change"] == 1

    @pytest.mark.asyncio
    async def test_list_device_wtps(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (0, [dict(WTP_WITH_CREDENTIAL)])

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.list_device_wtps(device="FGT-01")

        assert "not-a-real-enc-blob" not in repr(result)
        assert result["wtps"][0]["wtp-id"] == "FP231FTF24000123"

    @pytest.mark.asyncio
    async def test_get_device_wtp(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.get.return_value = (0, dict(WTP_WITH_CREDENTIAL))

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.get_device_wtp(
                device="FGT-01", wtp_id="FP231FTF24000123"
            )

        assert "not-a-real-enc-blob" not in repr(result)
        assert result["wtp"]["name"] == "ap-hallway"


class TestWtpCredentialSanitizerRecurses:
    """Same shape hazard as the VAP sanitizer: wtp-profile nests
    sam-private-key-password inside radio-1..radio-4, not at the top level.
    """

    def test_a_credential_nested_under_a_radio_is_stripped(self) -> None:
        nested = {
            "name": "AP-profile",
            "radio-1": {"band": "802.11ax-5G", "sam-private-key-password": SECRET_ENC_BLOB},
        }

        out = device_config_tools._sanitize_wtp_profile_result(nested)

        assert "not-a-real-enc-blob" not in repr(out)
        assert out["radio-1"]["band"] == "802.11ax-5G"

    def test_a_credential_inside_a_list_of_dicts_is_stripped(self) -> None:
        nested = {"results": [{"wtp-id": "FP1", "login-passwd": SECRET_ENC_BLOB}]}

        out = device_config_tools._sanitize_wtp_result(nested)

        assert "not-a-real-enc-blob" not in repr(out)
        assert out["results"][0]["wtp-id"] == "FP1"


class TestTheWtpStripCannotBeForgotten:
    """A future wtp/wtp-profile-returning tool must not silently miss the
    strip. Same discipline as PR #51's dvmdb-device equivalent."""

    def test_every_wtp_returning_tool_calls_a_sanitizer(self) -> None:
        expected = {
            "list_device_wtp_profiles": "_sanitize_wtp_profile_result",
            "get_device_wtp_profile": "_sanitize_wtp_profile_result",
            "list_device_wtps": "_sanitize_wtp_result",
            "get_device_wtp": "_sanitize_wtp_result",
        }

        for tool_name, helper_name in expected.items():
            source = inspect.getsource(getattr(device_config_tools, tool_name))
            assert helper_name in source, (
                f"device_config_tools.{tool_name} returns wtp/wtp-profile records "
                f"without calling {helper_name}"
            )


class TestOweMode:
    """`owe` is advertised in the docstring and was reachable but untested.

    Deleting its branch let it fall through to the reject path, and all 33
    tests still passed, so nothing proved the mode worked at all.
    """

    @pytest.mark.asyncio
    async def test_owe_needs_no_credential_and_enables_pmf(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.add.return_value = (0, {"name": "OPEN-SECURE"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.create_device_vap(
                device="FGT-01", name="OPEN-SECURE", ssid="guest", security="owe"
            )

        assert result.get("success") is True
        data = mock_fmg_instance.add.call_args.kwargs["data"]
        assert data["security"] == "owe"
        assert data["pmf"] == "enable"
        assert "passphrase" not in data
        assert "sae-password" not in data


class TestSixGhzWpa3Guard:
    """6 GHz radios are WPA3-only, so check the VAP before staging (#47).

    The guard keys off the radio's ``band``, never the radio index. The
    maintainer retracted the claim that radio-3 is special after checking a
    live 120G, and the schema offers the 6 GHz bands on every index, so an
    index-keyed guard would refuse a legitimate WPA2 SSID on an AP whose
    radio-3 is 5 GHz.

    The tiers are asymmetric on purpose. Refusal is reserved for modes the
    maintainer's review attested are rejected; everything uncertain warns and
    still stages, because the install is the real gate and a false refusal
    tells the operator something untrue.
    """

    PROFILE_6G = {
        "name": "AP-profile",
        "radio-1": {"vap-all": "manual", "band": "802.11ax-5G"},
        "radio-3": {"vap-all": "manual", "band": "802.11ax-6G"},
    }

    @staticmethod
    def _gets(mock_fmg_instance: MagicMock, vap_reply: Any) -> None:
        """Profile read first, then the VAP read the guard adds."""
        mock_fmg_instance.get.side_effect = [
            (0, dict(TestSixGhzWpa3Guard.PROFILE_6G)),
            vap_reply,
        ]
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

    @pytest.mark.asyncio
    async def test_a_wpa2_vap_on_a_6ghz_radio_is_refused_and_nothing_is_staged(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        self._gets(mock_fmg_instance, (0, {"name": "guest", "security": "wpa2-only-personal"}))

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="guest", radios=[3]
            )

        assert result.get("error_code") == "validation_error"
        assert "wpa2-only-personal" in result["error"]
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_one_bad_radio_refuses_the_whole_call(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # Staging radio-1 and silently dropping radio-3 would be a change of
        # scope the caller never asked for. Refuse everything instead.
        self._gets(mock_fmg_instance, (0, {"security": "open"}))

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="guest", radios=[1, 3]
            )

        assert result.get("error_code") == "validation_error"
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("mode", ["wpa3-sae", "owe", "WPA3-SAE"])
    async def test_a_wpa3_vap_is_staged_without_a_warning(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock, mode: str
    ) -> None:
        self._gets(mock_fmg_instance, (0, {"security": mode}))

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="corp", radios=[3]
            )

        assert result.get("success") is True
        assert "warning" not in result
        mock_fmg_instance.update.assert_called_once()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "vap_reply",
        [
            (0, {"security": "wpa3-sae-transition"}),
            (0, {"security": "wpa3-only-enterprise"}),
            (0, {"name": "corp"}),
            (0, {}),
            (0, []),
        ],
        ids=["transition", "enterprise", "no-security-key", "empty-dict", "empty-list"],
    )
    async def test_an_unconfirmed_mode_warns_but_still_stages(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock, vap_reply: Any
    ) -> None:
        # Every one of these is something nobody has measured on a 6 GHz
        # radio. Refusing them would be shipping recollection as a rule.
        self._gets(mock_fmg_instance, vap_reply)

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="corp", radios=[3]
            )

        assert result.get("success") is True
        assert "warning" in result
        assert "6 GHz" in result["warning"]
        mock_fmg_instance.update.assert_called_once()

    @pytest.mark.asyncio
    async def test_an_unreadable_vap_warns_but_still_stages(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # Refusing here would make a 6 GHz target stricter about a dangling
        # VAP name than radios 1 and 2, which stage one happily today.
        mock_fmg_instance.get.side_effect = [
            (0, dict(self.PROFILE_6G)),
            RuntimeError("boom"),
        ]
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="ghost", radios=[3]
            )

        assert result.get("success") is True
        assert "could not be read" in result["warning"]
        mock_fmg_instance.update.assert_called_once()

    @pytest.mark.asyncio
    async def test_a_band_stored_as_a_one_element_list_is_still_detected(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # FortiManager stores some scalars as one-element lists; channel is
        # documented that way in this module and vaps arrives as a list.
        mock_fmg_instance.get.side_effect = [
            (0, {"name": "AP-profile", "radio-3": {"vap-all": "manual", "band": ["802.11be-6G"]}}),
            (0, {"security": "open"}),
        ]

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="guest", radios=[3]
            )

        assert result.get("error_code") == "validation_error"
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "radio",
        [
            {"vap-all": "manual"},
            {"vap-all": "manual", "band": "802.11ax-5G"},
            {"vap-all": "manual", "band": ""},
            {"vap-all": "manual", "band": ["a", "b"]},
        ],
        ids=["band-absent", "five-ghz", "band-empty", "band-multi-list"],
    )
    async def test_a_non_6ghz_or_unknown_band_costs_no_extra_read(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock, radio: dict
    ) -> None:
        # Fail-open, and cheap: a radio with no band is the ordinary case,
        # and the VAP read must not happen at all on that path.
        mock_fmg_instance.get.return_value = (0, {"name": "AP-profile", "radio-1": radio})
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="guest", radios=[1]
            )

        assert result.get("success") is True
        assert "warning" not in result
        assert mock_fmg_instance.get.call_count == 1, "the VAP read must not fire"

    @pytest.mark.asyncio
    async def test_the_vap_object_is_never_echoed(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # The VAP carries encrypted passphrase and sae-password blobs. Only
        # the security field is read out of it.
        self._gets(
            mock_fmg_instance,
            (0, {"security": "wpa2-only-personal", "passphrase": "ENC-not-a-real-secret"}),
        )

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="guest", radios=[3]
            )

        assert "ENC-not-a-real-secret" not in repr(result)

    @pytest.mark.asyncio
    async def test_the_vap_read_uses_the_per_name_url(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # Nothing pinned this URL, so dropping the /{name} segment passed the
        # whole suite: the guard would then read the WHOLE VAP collection,
        # every encrypted credential included, to look at one field. The
        # module pins delete_device_vap's per-name URL the same way.
        self._gets(mock_fmg_instance, (0, {"security": "wpa3-sae"}))

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="corp", radios=[3]
            )

        vap_read = mock_fmg_instance.get.call_args_list[1]
        assert vap_read[0][0] == "/pm/config/device/FGT-01/vdom/root/wireless-controller/vap/corp"

    @pytest.mark.asyncio
    async def test_only_the_targeted_radios_are_checked(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # The profile HAS a 6 GHz radio, but it was not requested. Scanning
        # every radio in the profile instead of the requested ones passed the
        # whole suite, because no other test has a 6 GHz radio present and
        # untargeted at the same time.
        mock_fmg_instance.get.return_value = (0, dict(self.PROFILE_6G))
        mock_fmg_instance.update.return_value = (0, {"name": "AP-profile"})

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="guest", radios=[1]
            )

        assert result.get("success") is True
        assert "warning" not in result
        assert mock_fmg_instance.get.call_count == 1, "an untargeted 6 GHz radio was checked"

    @pytest.mark.asyncio
    async def test_an_already_assigned_vap_is_still_checked(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # BEHAVIOUR CHANGE, pinned deliberately. Before the guard, a VAP
        # already present on a manual radio short-circuited to a success
        # ("already assigned") without looking at security. It now errors.
        #
        # Intended: the misconfiguration is already staged on the device and
        # will fail at install, so reporting success would be telling the
        # operator their 6 GHz SSID is fine when it is not. Nothing is
        # written either way.
        mock_fmg_instance.get.side_effect = [
            (
                0,
                {
                    "name": "AP-profile",
                    "radio-3": {"vap-all": "manual", "vaps": ["guest"], "band": "802.11ax-6G"},
                },
            ),
            (0, {"security": "open"}),
        ]

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="guest", radios=[3]
            )

        assert result.get("error_code") == "validation_error"
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_an_already_assigned_vap_can_still_warn(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        # The warn-tier half of the same path: success, no write, warning.
        mock_fmg_instance.get.side_effect = [
            (
                0,
                {
                    "name": "AP-profile",
                    "radio-3": {"vap-all": "manual", "vaps": ["corp"], "band": "802.11ax-6G"},
                },
            ),
            (0, {"security": "wpa3-sae-transition"}),
        ]

        with patch.object(device_config_tools, "get_fmg_client", return_value=mock_client):
            result = await device_config_tools.assign_vap_to_wtp_profile(
                device="FGT-01", profile="AP-profile", vap="corp", radios=[3]
            )

        assert result.get("success") is True
        assert "warning" in result
        mock_fmg_instance.update.assert_not_called()
