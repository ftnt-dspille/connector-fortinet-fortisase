"""Pydantic models for every operation: the input a playbook sends and the output it gets back.

``OPERATION_MODELS`` maps each operation to ``(InputModel, OutputModel)``. The connector still
returns plain dicts; these models are the contract, and the tests check the recorded FortiSASE answers
against them. Extra keys are allowed, so a field FortiSASE adds later does not break a playbook.
"""
from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class _Model(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class GetServiceInput(_Model):
    service_name: str


class GetServiceOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetServicesInput(_Model):
    """No fields."""


class GetServicesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class CreateServiceInput(_Model):
    primaryKey: str
    category: str
    protocol: str
    proxy: Optional[bool] = None
    tcpPortrange: Any
    udpPortrange: Any = None
    sctpPortrange: Any = None


class CreateServiceOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class DeleteServiceInput(_Model):
    primaryKey: str


class DeleteServiceOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class GetServiceGroupsInput(_Model):
    """No fields."""


class GetServiceGroupsOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetServiceCategoriesInput(_Model):
    """No fields."""


class GetServiceCategoriesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetHostInput(_Model):
    host_name: str


class GetHostOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetHostsInput(_Model):
    """No fields."""


class GetHostsOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class CreateHostInput(_Model):
    primaryKey: str
    type: str
    subnet: Optional[str] = None
    startIp: Optional[str] = None
    endIp: Optional[str] = None
    fqdn: Optional[str] = None
    countryId: Optional[str] = None
    location: str


class CreateHostOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class DeleteHostInput(_Model):
    primaryKey: str


class DeleteHostOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class GetHostGroupsInput(_Model):
    """No fields."""


class GetHostGroupsOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetHostGroupInput(_Model):
    host_group: str


class GetHostGroupOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class CreateHostGroupInput(_Model):
    host_group: str
    hosts: Any = None


class CreateHostGroupOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class DeleteHostGroupInput(_Model):
    host_group: str


class DeleteHostGroupOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class AddHostsToHostGroupInput(_Model):
    host_group: str
    hosts: Any


class AddHostsToHostGroupOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None
    added_hosts: Optional[list[Any]] = None


class RemoveHostsFromHostGroupInput(_Model):
    host_group: str
    hosts: Any


class RemoveHostsFromHostGroupOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None
    removed_hosts: Optional[list[Any]] = None


class GetDnsRulesInput(_Model):
    """No fields."""


class GetDnsRulesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetFortiguardCategoriesInput(_Model):
    """No fields."""


class GetFortiguardCategoriesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetFortiguardLocalCategoriesInput(_Model):
    """No fields."""


class GetFortiguardLocalCategoriesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetFortiguardLocalCategoryInput(_Model):
    category: str


class GetFortiguardLocalCategoryOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class CreateFortiguardLocalCategoryInput(_Model):
    category: str
    urls: Optional[str] = None
    threat_weight: Optional[str] = None


class CreateFortiguardLocalCategoryOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class UpdateFortiguardLocalCategoryInput(_Model):
    category: str
    urls: Optional[str] = None
    threat_weight: Optional[str] = None


class UpdateFortiguardLocalCategoryOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class AddUrlsToFortiguardLocalCategoryInput(_Model):
    category: str
    urls: str
    threat_weight: Optional[str] = None


class AddUrlsToFortiguardLocalCategoryOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None
    added_urls: Optional[list[Any]] = None


class RemoveUrlsFromFortiguardLocalCategoryInput(_Model):
    category: str
    urls: str
    threat_weight: Optional[str] = None


class RemoveUrlsFromFortiguardLocalCategoryOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None
    removed_urls: Optional[list[Any]] = None


class DeleteFortiguardLocalCategoryInput(_Model):
    category: str


class DeleteFortiguardLocalCategoryOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class GetUsersInput(_Model):
    """No fields."""


class GetUsersOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetUserInput(_Model):
    username: str


class GetUserOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetUserGroupsInput(_Model):
    """No fields."""


class GetUserGroupsOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetUserGroupInput(_Model):
    user_group: str


class GetUserGroupOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class CreateUserInput(_Model):
    username: str
    password: str
    email: Optional[str] = None


class CreateUserOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class DeleteUserInput(_Model):
    username: str


class DeleteUserOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class DisableUserInput(_Model):
    username: str


class DisableUserOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class EnableUserInput(_Model):
    username: str


class EnableUserOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class GetInternalPoliciesInput(_Model):
    """No fields."""


class GetInternalPoliciesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetInternalProxyPoliciesInput(_Model):
    """No fields."""


class GetInternalProxyPoliciesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetInternalReversePoliciesInput(_Model):
    """No fields."""


class GetInternalReversePoliciesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetOutboundPoliciesInput(_Model):
    """No fields."""


class GetOutboundPoliciesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetOutboundProxyPoliciesInput(_Model):
    """No fields."""


class GetOutboundProxyPoliciesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetEndpointToEndpointPoliciesInput(_Model):
    """No fields."""


class GetEndpointToEndpointPoliciesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class CreateToHubPolicyInput(_Model):
    policy_config: Any


class CreateToHubPolicyOutput(_Model):
    policy: Optional[dict[str, Any]] = None


class CreateFromHubPolicyInput(_Model):
    policy_config: Any


class CreateFromHubPolicyOutput(_Model):
    policy: Optional[dict[str, Any]] = None


class GetEndpointPoliciesInput(_Model):
    """No fields."""


class GetEndpointPoliciesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetZtnaTagRulesInput(_Model):
    """No fields."""


class GetZtnaTagRulesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetEndpointsInput(_Model):
    """No fields."""


class GetEndpointsOutputData(_Model):
    endpoints: Optional[list[Any]] = None


class GetEndpointsOutput(_Model):
    code: Optional[int] = None
    data: Optional[GetEndpointsOutputData] = None


class GetEndpointInput(_Model):
    device_id: str


class GetEndpointOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class GetEndpointSoftwareInput(_Model):
    device_id: str


class GetEndpointSoftwareOutputData(_Model):
    software: Optional[list[Any]] = None


class GetEndpointSoftwareOutput(_Model):
    code: Optional[int] = None
    data: Optional[GetEndpointSoftwareOutputData] = None


class GetEndpointUidTagsInput(_Model):
    device_id: Optional[str] = None


class GetEndpointUidTagsOutputData(_Model):
    uidTagLists: Optional[dict[str, Any]] = None


class GetEndpointUidTagsOutput(_Model):
    code: Optional[int] = None
    data: Optional[GetEndpointUidTagsOutputData] = None


class GetVulnerabilitiesInput(_Model):
    """No fields."""


class GetVulnerabilitiesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetVulnerableEndpointsInput(_Model):
    vulnerability_id: str


class GetVulnerableEndpointsOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class GetVpnSessionsInput(_Model):
    """No fields."""


class GetVpnSessionsOutputDataItem(_Model):
    region: Optional[str] = None
    regionLabel: Optional[str] = None
    data: Optional[list[Any]] = None


class GetVpnSessionsOutput(_Model):
    code: Optional[int] = None
    data: Optional[list[GetVpnSessionsOutputDataItem]] = None


class GetSwgSessionsInput(_Model):
    """No fields."""


class GetSwgSessionsOutputDataItem(_Model):
    region: Optional[str] = None
    regionLabel: Optional[str] = None
    data: Optional[list[Any]] = None


class GetSwgSessionsOutput(_Model):
    code: Optional[int] = None
    data: Optional[list[GetSwgSessionsOutputDataItem]] = None


class DeauthVpnSessionsInput(_Model):
    usernames: Any


class DeauthVpnSessionsOutputData(_Model):
    usernames: Optional[dict[str, Any]] = None


class DeauthVpnSessionsOutput(_Model):
    code: Optional[int] = None
    data: Optional[DeauthVpnSessionsOutputData] = None


class DeauthSwgSessionsInput(_Model):
    usernames: Any


class DeauthSwgSessionsOutputData(_Model):
    usernames: Optional[dict[str, Any]] = None


class DeauthSwgSessionsOutput(_Model):
    code: Optional[int] = None
    data: Optional[DeauthSwgSessionsOutputData] = None


class QuarantineEndpointsInput(_Model):
    device_ids: str


class QuarantineEndpointsOutput(_Model):
    code: Optional[int] = None


class UnquarantineEndpointsInput(_Model):
    device_ids: str


class UnquarantineEndpointsOutput(_Model):
    code: Optional[int] = None


class GetTrafficHistoryInput(_Model):
    traffic_type: Optional[str] = None
    period: Optional[str] = None


class GetTrafficHistoryOutputData(_Model):
    datasets: Optional[list[Any]] = None


class GetTrafficHistoryOutput(_Model):
    code: Optional[int] = None
    data: Optional[GetTrafficHistoryOutputData] = None


class GetSpaNetworkConfigurationInput(_Model):
    """No fields."""


class GetSpaNetworkConfigurationOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class GetSpaServiceConnectionsInput(_Model):
    """No fields."""


class GetSpaServiceConnectionsOutput(_Model):
    code: Optional[int] = None
    hubs: Optional[list[Any]] = None


class GetSpaServiceConnectionInput(_Model):
    service_connection_id: str


class GetSpaServiceConnectionOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


class GenericApiCallInput(_Model):
    method: str
    endpoint: str
    data: Any = None


class GenericApiCallOutput(_Model):
    result: Optional[dict[str, Any]] = None


class GetServiceOptionsInput(_Model):
    """No fields."""


class GetServiceOptionsItem(_Model):
    value: Any = None
    title: Optional[str] = None


GetServiceOptionsOutput = list[GetServiceOptionsItem]


class GetHostOptionsInput(_Model):
    """No fields."""


class GetHostOptionsItem(_Model):
    value: Any = None
    title: Optional[str] = None


GetHostOptionsOutput = list[GetHostOptionsItem]


class GetHostGroupOptionsInput(_Model):
    """No fields."""


class GetHostGroupOptionsItem(_Model):
    value: Any = None
    title: Optional[str] = None


GetHostGroupOptionsOutput = list[GetHostGroupOptionsItem]


class GetUserOptionsInput(_Model):
    """No fields."""


class GetUserOptionsItem(_Model):
    value: Any = None
    title: Optional[str] = None


GetUserOptionsOutput = list[GetUserOptionsItem]


class GetUserGroupOptionsInput(_Model):
    """No fields."""


class GetUserGroupOptionsItem(_Model):
    value: Any = None
    title: Optional[str] = None


GetUserGroupOptionsOutput = list[GetUserGroupOptionsItem]


class GetLocalCategoryOptionsInput(_Model):
    """No fields."""


class GetLocalCategoryOptionsItem(_Model):
    value: Any = None
    title: Optional[str] = None


GetLocalCategoryOptionsOutput = list[GetLocalCategoryOptionsItem]


class GetPolicyInput(_Model):
    policy_type: str
    policy_name: str


class GetPolicyOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class CreatePolicyInput(_Model):
    policy_type: str
    policy_name: str
    action: str
    sources: Optional[str] = None
    destinations: Optional[str] = None
    services: Optional[str] = None
    users: Optional[str] = None
    profile_group: Optional[str] = None
    scope: Optional[str] = None
    log_traffic: Optional[str] = None
    schedule: Optional[str] = None
    comments: Optional[str] = None
    enabled: Optional[bool] = None
    position: Optional[str] = None


class CreatePolicyOutputData(_Model):
    primaryKey: Optional[str] = None


class CreatePolicyOutput(_Model):
    code: Optional[int] = None
    data: Optional[CreatePolicyOutputData] = None


class UpdatePolicyInput(_Model):
    policy_type: str
    policy_name: str
    action: Optional[str] = None
    sources: Optional[str] = None
    destinations: Optional[str] = None
    services: Optional[str] = None
    users: Optional[str] = None
    profile_group: Optional[str] = None
    scope: Optional[str] = None
    log_traffic: Optional[str] = None
    schedule: Optional[str] = None
    comments: Optional[str] = None


class UpdatePolicyOutputData(_Model):
    primaryKey: Optional[str] = None


class UpdatePolicyOutput(_Model):
    code: Optional[int] = None
    data: Optional[UpdatePolicyOutputData] = None


class DeletePolicyInput(_Model):
    policy_type: str
    policy_name: str


class DeletePolicyOutputData(_Model):
    primaryKey: Optional[str] = None


class DeletePolicyOutput(_Model):
    code: Optional[int] = None
    data: Optional[DeletePolicyOutputData] = None


class SetPolicyStatusInput(_Model):
    policy_type: str
    policy_name: str
    status: str


class SetPolicyStatusOutputData(_Model):
    primaryKey: Optional[str] = None


class SetPolicyStatusOutput(_Model):
    code: Optional[int] = None
    data: Optional[SetPolicyStatusOutputData] = None
    previous_status: Optional[str] = None
    status: Optional[str] = None


class AddToPolicyInput(_Model):
    policy_type: str
    policy_name: str
    field: str
    members: str


class AddToPolicyOutputData(_Model):
    primaryKey: Optional[str] = None


class AddToPolicyOutput(_Model):
    code: Optional[int] = None
    data: Optional[AddToPolicyOutputData] = None
    added: Optional[list[Any]] = None


class RemoveFromPolicyInput(_Model):
    policy_type: str
    policy_name: str
    field: str
    members: str


class RemoveFromPolicyOutputData(_Model):
    primaryKey: Optional[str] = None


class RemoveFromPolicyOutput(_Model):
    code: Optional[int] = None
    data: Optional[RemoveFromPolicyOutputData] = None
    removed: Optional[list[Any]] = None


class MovePolicyInput(_Model):
    policy_type: str
    policy_name: str
    position: str
    reference_policy: Optional[str] = None


class MovePolicyOutputData(_Model):
    primaryKey: Optional[str] = None


class MovePolicyOutput(_Model):
    code: Optional[int] = None
    data: Optional[MovePolicyOutputData] = None
    order: Optional[list[Any]] = None


class FindObjectUsageInput(_Model):
    object_name: str


class FindObjectUsageOutputDataItem(_Model):
    kind: Optional[str] = None
    name: Optional[str] = None
    field: Optional[str] = None
    enabled: Optional[bool] = None


class FindObjectUsageOutput(_Model):
    code: Optional[int] = None
    data: Optional[list[FindObjectUsageOutputDataItem]] = None
    in_use: Optional[bool] = None
    not_checked: Optional[list[Any]] = None


class UpdateHostInput(_Model):
    primaryKey: str
    subnet: Optional[str] = None
    startIp: Optional[str] = None
    endIp: Optional[str] = None
    fqdn: Optional[str] = None
    countryId: Optional[str] = None


class UpdateHostOutputData(_Model):
    primaryKey: Optional[str] = None


class UpdateHostOutput(_Model):
    code: Optional[int] = None
    data: Optional[UpdateHostOutputData] = None


class CreateServiceGroupInput(_Model):
    service_group: str
    services: str


class CreateServiceGroupOutputData(_Model):
    primaryKey: Optional[str] = None


class CreateServiceGroupOutput(_Model):
    code: Optional[int] = None
    data: Optional[CreateServiceGroupOutputData] = None


class DeleteServiceGroupInput(_Model):
    service_group: str


class DeleteServiceGroupOutputData(_Model):
    primaryKey: Optional[str] = None


class DeleteServiceGroupOutput(_Model):
    code: Optional[int] = None
    data: Optional[DeleteServiceGroupOutputData] = None


class CreateUserGroupInput(_Model):
    user_group: str
    usernames: Optional[str] = None


class CreateUserGroupOutputData(_Model):
    primaryKey: Optional[str] = None


class CreateUserGroupOutput(_Model):
    code: Optional[int] = None
    data: Optional[CreateUserGroupOutputData] = None


class DeleteUserGroupInput(_Model):
    user_group: str


class DeleteUserGroupOutputData(_Model):
    primaryKey: Optional[str] = None


class DeleteUserGroupOutput(_Model):
    code: Optional[int] = None
    data: Optional[DeleteUserGroupOutputData] = None


class AddUsersToUserGroupInput(_Model):
    user_group: str
    usernames: str


class AddUsersToUserGroupOutputData(_Model):
    primaryKey: Optional[str] = None


class AddUsersToUserGroupOutput(_Model):
    code: Optional[int] = None
    data: Optional[AddUsersToUserGroupOutputData] = None
    added_users: Optional[list[Any]] = None


class RemoveUsersFromUserGroupInput(_Model):
    user_group: str
    usernames: str


class RemoveUsersFromUserGroupOutputData(_Model):
    primaryKey: Optional[str] = None


class RemoveUsersFromUserGroupOutput(_Model):
    code: Optional[int] = None
    data: Optional[RemoveUsersFromUserGroupOutputData] = None
    removed_users: Optional[list[Any]] = None


class GetProfileGroupsInput(_Model):
    """No fields."""


class GetProfileGroupsOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class CreateProfileGroupInput(_Model):
    profile_group: str


class CreateProfileGroupOutputData(_Model):
    primaryKey: Optional[str] = None


class CreateProfileGroupOutput(_Model):
    code: Optional[int] = None
    data: Optional[CreateProfileGroupOutputData] = None


class DeleteProfileGroupInput(_Model):
    profile_group: str


class DeleteProfileGroupOutputData(_Model):
    primaryKey: Optional[str] = None


class DeleteProfileGroupOutput(_Model):
    code: Optional[int] = None
    data: Optional[DeleteProfileGroupOutputData] = None


class SetProfileStatusInput(_Model):
    profile_group: str
    profile_type: str
    status: str


class SetProfileStatusOutputData(_Model):
    primaryKey: Optional[str] = None


class SetProfileStatusOutput(_Model):
    code: Optional[int] = None
    data: Optional[SetProfileStatusOutputData] = None
    previous_status: Optional[str] = None


class GetSecurityProfilesInput(_Model):
    profile_type: str
    profile_name: Optional[str] = None


class GetSecurityProfilesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class UpdateSecurityProfileInput(_Model):
    profile_type: str
    profile_name: str
    settings: Any


class UpdateSecurityProfileOutputData(_Model):
    primaryKey: Optional[str] = None


class UpdateSecurityProfileOutput(_Model):
    code: Optional[int] = None
    data: Optional[UpdateSecurityProfileOutputData] = None


class SetWebFilterCategoryActionInput(_Model):
    profile_name: str
    category: str
    action: str


class SetWebFilterCategoryActionOutputData(_Model):
    primaryKey: Optional[str] = None


class SetWebFilterCategoryActionOutput(_Model):
    code: Optional[int] = None
    data: Optional[SetWebFilterCategoryActionOutputData] = None
    previous_action: Optional[str] = None


class GetThreatFeedsInput(_Model):
    feed_type: str


class GetThreatFeedsOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class CreateThreatFeedInput(_Model):
    feed_type: str
    feed_name: str
    uri: str
    refresh_rate: Optional[int] = None
    comments: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None


class CreateThreatFeedOutputData(_Model):
    primaryKey: Optional[str] = None


class CreateThreatFeedOutput(_Model):
    code: Optional[int] = None
    data: Optional[CreateThreatFeedOutputData] = None


class DeleteThreatFeedInput(_Model):
    feed_type: str
    feed_name: str


class DeleteThreatFeedOutputData(_Model):
    primaryKey: Optional[str] = None


class DeleteThreatFeedOutput(_Model):
    code: Optional[int] = None
    data: Optional[DeleteThreatFeedOutputData] = None


class GetSchedulesInput(_Model):
    schedule_type: str


class GetSchedulesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class CreateRecurringScheduleInput(_Model):
    schedule_name: str
    days: str
    start_time: str
    end_time: str


class CreateRecurringScheduleOutputData(_Model):
    primaryKey: Optional[str] = None


class CreateRecurringScheduleOutput(_Model):
    code: Optional[int] = None
    data: Optional[CreateRecurringScheduleOutputData] = None


class DeleteScheduleInput(_Model):
    schedule_type: str
    schedule_name: str


class DeleteScheduleOutputData(_Model):
    primaryKey: Optional[str] = None


class DeleteScheduleOutput(_Model):
    code: Optional[int] = None
    data: Optional[DeleteScheduleOutputData] = None


class CreateDnsRuleInput(_Model):
    domains: str
    primary_dns: str
    secondary_dns: Optional[str] = None
    for_private: Optional[bool] = None


class CreateDnsRuleOutputData(_Model):
    primaryKey: Optional[str] = None


class CreateDnsRuleOutput(_Model):
    code: Optional[int] = None
    data: Optional[CreateDnsRuleOutputData] = None


class DeleteDnsRuleInput(_Model):
    rule_id: str


class DeleteDnsRuleOutputData(_Model):
    primaryKey: Optional[str] = None


class DeleteDnsRuleOutput(_Model):
    code: Optional[int] = None
    data: Optional[DeleteDnsRuleOutputData] = None


class SetZtnaTagRuleStatusInput(_Model):
    tag_rule: str
    status: str


class SetZtnaTagRuleStatusOutputData(_Model):
    primaryKey: Optional[str] = None


class SetZtnaTagRuleStatusOutput(_Model):
    code: Optional[int] = None
    data: Optional[SetZtnaTagRuleStatusOutputData] = None
    previous_status: Optional[str] = None


class GetEdgeDevicesInput(_Model):
    device_type: str


class GetEdgeDevicesOutput(_Model):
    code: Optional[int] = None
    data: Any = None


class SetEdgeDeviceStatusInput(_Model):
    device_type: str
    device_id: str
    status: str


class SetEdgeDeviceStatusOutputData(_Model):
    primaryKey: Optional[str] = None


class SetEdgeDeviceStatusOutput(_Model):
    code: Optional[int] = None
    data: Optional[SetEdgeDeviceStatusOutputData] = None


class GetProfileGroupOptionsInput(_Model):
    """No fields."""


class GetProfileGroupOptionsOutput(_Model):
    code: Optional[int] = None
    data: Optional[dict[str, Any]] = None


OPERATION_MODELS: dict[str, tuple[Any, Any]] = {
    "get_service": (GetServiceInput, GetServiceOutput),
    "get_services": (GetServicesInput, GetServicesOutput),
    "create_service": (CreateServiceInput, CreateServiceOutput),
    "delete_service": (DeleteServiceInput, DeleteServiceOutput),
    "get_service_groups": (GetServiceGroupsInput, GetServiceGroupsOutput),
    "get_service_categories": (GetServiceCategoriesInput, GetServiceCategoriesOutput),
    "get_host": (GetHostInput, GetHostOutput),
    "get_hosts": (GetHostsInput, GetHostsOutput),
    "create_host": (CreateHostInput, CreateHostOutput),
    "delete_host": (DeleteHostInput, DeleteHostOutput),
    "get_host_groups": (GetHostGroupsInput, GetHostGroupsOutput),
    "get_host_group": (GetHostGroupInput, GetHostGroupOutput),
    "create_host_group": (CreateHostGroupInput, CreateHostGroupOutput),
    "delete_host_group": (DeleteHostGroupInput, DeleteHostGroupOutput),
    "add_hosts_to_host_group": (AddHostsToHostGroupInput, AddHostsToHostGroupOutput),
    "remove_hosts_from_host_group": (RemoveHostsFromHostGroupInput, RemoveHostsFromHostGroupOutput),
    "get_dns_rules": (GetDnsRulesInput, GetDnsRulesOutput),
    "get_fortiguard_categories": (GetFortiguardCategoriesInput, GetFortiguardCategoriesOutput),
    "get_fortiguard_local_categories": (GetFortiguardLocalCategoriesInput, GetFortiguardLocalCategoriesOutput),
    "get_fortiguard_local_category": (GetFortiguardLocalCategoryInput, GetFortiguardLocalCategoryOutput),
    "create_fortiguard_local_category": (CreateFortiguardLocalCategoryInput, CreateFortiguardLocalCategoryOutput),
    "update_fortiguard_local_category": (UpdateFortiguardLocalCategoryInput, UpdateFortiguardLocalCategoryOutput),
    "add_urls_to_fortiguard_local_category": (AddUrlsToFortiguardLocalCategoryInput, AddUrlsToFortiguardLocalCategoryOutput),
    "remove_urls_from_fortiguard_local_category": (RemoveUrlsFromFortiguardLocalCategoryInput, RemoveUrlsFromFortiguardLocalCategoryOutput),
    "delete_fortiguard_local_category": (DeleteFortiguardLocalCategoryInput, DeleteFortiguardLocalCategoryOutput),
    "get_users": (GetUsersInput, GetUsersOutput),
    "get_user": (GetUserInput, GetUserOutput),
    "get_user_groups": (GetUserGroupsInput, GetUserGroupsOutput),
    "get_user_group": (GetUserGroupInput, GetUserGroupOutput),
    "create_user": (CreateUserInput, CreateUserOutput),
    "delete_user": (DeleteUserInput, DeleteUserOutput),
    "disable_user": (DisableUserInput, DisableUserOutput),
    "enable_user": (EnableUserInput, EnableUserOutput),
    "get_internal_policies": (GetInternalPoliciesInput, GetInternalPoliciesOutput),
    "get_internal_proxy_policies": (GetInternalProxyPoliciesInput, GetInternalProxyPoliciesOutput),
    "get_internal_reverse_policies": (GetInternalReversePoliciesInput, GetInternalReversePoliciesOutput),
    "get_outbound_policies": (GetOutboundPoliciesInput, GetOutboundPoliciesOutput),
    "get_outbound_proxy_policies": (GetOutboundProxyPoliciesInput, GetOutboundProxyPoliciesOutput),
    "get_endpoint_to_endpoint_policies": (GetEndpointToEndpointPoliciesInput, GetEndpointToEndpointPoliciesOutput),
    "create_to_hub_policy": (CreateToHubPolicyInput, CreateToHubPolicyOutput),
    "create_from_hub_policy": (CreateFromHubPolicyInput, CreateFromHubPolicyOutput),
    "get_endpoint_policies": (GetEndpointPoliciesInput, GetEndpointPoliciesOutput),
    "get_ztna_tag_rules": (GetZtnaTagRulesInput, GetZtnaTagRulesOutput),
    "get_endpoints": (GetEndpointsInput, GetEndpointsOutput),
    "get_endpoint": (GetEndpointInput, GetEndpointOutput),
    "get_endpoint_software": (GetEndpointSoftwareInput, GetEndpointSoftwareOutput),
    "get_endpoint_uid_tags": (GetEndpointUidTagsInput, GetEndpointUidTagsOutput),
    "get_vulnerabilities": (GetVulnerabilitiesInput, GetVulnerabilitiesOutput),
    "get_vulnerable_endpoints": (GetVulnerableEndpointsInput, GetVulnerableEndpointsOutput),
    "get_vpn_sessions": (GetVpnSessionsInput, GetVpnSessionsOutput),
    "get_swg_sessions": (GetSwgSessionsInput, GetSwgSessionsOutput),
    "deauth_vpn_sessions": (DeauthVpnSessionsInput, DeauthVpnSessionsOutput),
    "deauth_swg_sessions": (DeauthSwgSessionsInput, DeauthSwgSessionsOutput),
    "quarantine_endpoints": (QuarantineEndpointsInput, QuarantineEndpointsOutput),
    "unquarantine_endpoints": (UnquarantineEndpointsInput, UnquarantineEndpointsOutput),
    "get_traffic_history": (GetTrafficHistoryInput, GetTrafficHistoryOutput),
    "get_spa_network_configuration": (GetSpaNetworkConfigurationInput, GetSpaNetworkConfigurationOutput),
    "get_spa_service_connections": (GetSpaServiceConnectionsInput, GetSpaServiceConnectionsOutput),
    "get_spa_service_connection": (GetSpaServiceConnectionInput, GetSpaServiceConnectionOutput),
    "generic_api_call": (GenericApiCallInput, GenericApiCallOutput),
    "get_service_options": (GetServiceOptionsInput, GetServiceOptionsOutput),
    "get_host_options": (GetHostOptionsInput, GetHostOptionsOutput),
    "get_host_group_options": (GetHostGroupOptionsInput, GetHostGroupOptionsOutput),
    "get_user_options": (GetUserOptionsInput, GetUserOptionsOutput),
    "get_user_group_options": (GetUserGroupOptionsInput, GetUserGroupOptionsOutput),
    "get_local_category_options": (GetLocalCategoryOptionsInput, GetLocalCategoryOptionsOutput),
    "get_policy": (GetPolicyInput, GetPolicyOutput),
    "create_policy": (CreatePolicyInput, CreatePolicyOutput),
    "update_policy": (UpdatePolicyInput, UpdatePolicyOutput),
    "delete_policy": (DeletePolicyInput, DeletePolicyOutput),
    "set_policy_status": (SetPolicyStatusInput, SetPolicyStatusOutput),
    "add_to_policy": (AddToPolicyInput, AddToPolicyOutput),
    "remove_from_policy": (RemoveFromPolicyInput, RemoveFromPolicyOutput),
    "move_policy": (MovePolicyInput, MovePolicyOutput),
    "find_object_usage": (FindObjectUsageInput, FindObjectUsageOutput),
    "update_host": (UpdateHostInput, UpdateHostOutput),
    "create_service_group": (CreateServiceGroupInput, CreateServiceGroupOutput),
    "delete_service_group": (DeleteServiceGroupInput, DeleteServiceGroupOutput),
    "create_user_group": (CreateUserGroupInput, CreateUserGroupOutput),
    "delete_user_group": (DeleteUserGroupInput, DeleteUserGroupOutput),
    "add_users_to_user_group": (AddUsersToUserGroupInput, AddUsersToUserGroupOutput),
    "remove_users_from_user_group": (RemoveUsersFromUserGroupInput, RemoveUsersFromUserGroupOutput),
    "get_profile_groups": (GetProfileGroupsInput, GetProfileGroupsOutput),
    "create_profile_group": (CreateProfileGroupInput, CreateProfileGroupOutput),
    "delete_profile_group": (DeleteProfileGroupInput, DeleteProfileGroupOutput),
    "set_profile_status": (SetProfileStatusInput, SetProfileStatusOutput),
    "get_security_profiles": (GetSecurityProfilesInput, GetSecurityProfilesOutput),
    "update_security_profile": (UpdateSecurityProfileInput, UpdateSecurityProfileOutput),
    "set_web_filter_category_action": (SetWebFilterCategoryActionInput, SetWebFilterCategoryActionOutput),
    "get_threat_feeds": (GetThreatFeedsInput, GetThreatFeedsOutput),
    "create_threat_feed": (CreateThreatFeedInput, CreateThreatFeedOutput),
    "delete_threat_feed": (DeleteThreatFeedInput, DeleteThreatFeedOutput),
    "get_schedules": (GetSchedulesInput, GetSchedulesOutput),
    "create_recurring_schedule": (CreateRecurringScheduleInput, CreateRecurringScheduleOutput),
    "delete_schedule": (DeleteScheduleInput, DeleteScheduleOutput),
    "create_dns_rule": (CreateDnsRuleInput, CreateDnsRuleOutput),
    "delete_dns_rule": (DeleteDnsRuleInput, DeleteDnsRuleOutput),
    "set_ztna_tag_rule_status": (SetZtnaTagRuleStatusInput, SetZtnaTagRuleStatusOutput),
    "get_edge_devices": (GetEdgeDevicesInput, GetEdgeDevicesOutput),
    "set_edge_device_status": (SetEdgeDeviceStatusInput, SetEdgeDeviceStatusOutput),
    "get_profile_group_options": (GetProfileGroupOptionsInput, GetProfileGroupOptionsOutput),
}
