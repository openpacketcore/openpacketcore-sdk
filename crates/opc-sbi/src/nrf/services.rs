//! Standard SBI service names (3GPP TS 29.510 §6.1.6.3.11, Table 6.1.6.3.11-1).
//!
//! These are the well-known `nfService` `serviceName` values used in NRF
//! registrations and OAuth 2.0 scopes. Vendor-specific or release-specific
//! service names can still be supplied as raw strings.

/// AMF Communication service (`Namf_Communication`).
pub const NAMF_COMM: &str = "namf-comm";
/// AMF Event Exposure service (`Namf_EventExposure`).
pub const NAMF_EVTS: &str = "namf-evts";
/// AMF Mobile Terminated service (`Namf_MT`).
pub const NAMF_MT: &str = "namf-mt";
/// AMF Location service (`Namf_Location`).
pub const NAMF_LOC: &str = "namf-loc";

/// SMF PDU Session service (`Nsmf_PDUSession`).
pub const NSMF_PDUSESSION: &str = "nsmf-pdusession";
/// SMF Event Exposure service (`Nsmf_EventExposure`).
pub const NSMF_EVENTEXPOSURE: &str = "nsmf-event-exposure";

/// NRF NFManagement service (`Nnrf_NFManagement`, legacy constant alias).
pub const NNF_NFM: &str = "nnrf-nfm";
/// NRF NFDiscovery service (`Nnrf_NFDiscovery`, legacy constant alias).
pub const NNF_DISC: &str = "nnrf-disc";
/// NRF NFManagement service (`Nnrf_NFManagement`).
pub const NNRF_NFM: &str = "nnrf-nfm";
/// NRF NFDiscovery service (`Nnrf_NFDiscovery`).
pub const NNRF_DISC: &str = "nnrf-disc";
/// NRF OAuth2 AccessToken service (`Nnrf_AccessToken`).
pub const NNRF_OAUTH2: &str = "nnrf-oauth2";

/// AUSF Authentication service (`Nausf_UEAuthentication`).
pub const NAUSF_AUTH: &str = "nausf-auth";

/// UDM Subscriber Data Management service (`Nudm_SubscriberDataManagement`).
pub const NUDM_SDM: &str = "nudm-sdm";
/// UDM UE Context Management service (`Nudm_UEContextManagement`).
pub const NUDM_UECM: &str = "nudm-uecm";
/// UDM UE Authentication service (`Nudm_UEAuthentication`).
pub const NUDM_UEAU: &str = "nudm-ueau";
/// UDM Event Exposure service (`Nudm_EventExposure`).
pub const NUDM_EE: &str = "nudm-ee";
/// UDM Parameter Provision service (`Nudm_ParameterProvision`).
pub const NUDM_PP: &str = "nudm-pp";

/// PCF Policy Authorization service (`Npcf_PolicyAuthorization`).
pub const NPCF_POLICYAUTHORIZATION: &str = "npcf-policyauthorization";
/// PCF AMPolicyControl service (`Npcf_AMPolicyControl`).
pub const NPCF_AM_POLICY_CONTROL: &str = "npcf-am-policy-control";
/// PCF SMPolicyControl service (`Npcf_SMPolicyControl`).
pub const NPCF_SMPOLICYCONTROL: &str = "npcf-smpolicycontrol";

/// NSSF NS Selection service (`Nnssf_NSSelection`, legacy constant alias).
pub const NSNSSF_NSSELECTION: &str = "nnssf-nsselection";
/// NSSF NS Selection service (`Nnssf_NSSelection`).
pub const NNSSF_NSSELECTION: &str = "nnssf-nsselection";

/// UDR Data Repository service (`Nudr_DataRepository`).
pub const NUDR_DR: &str = "nudr-dr";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_constants_match_ts29510_table_6_1_6_3_11_1() {
        // Every constant must match the exact 3GPP TS 29.510 §6.1.6.3.11
        // Table 6.1.6.3.11-1 (`ServiceName`) wire spelling, including 3GPP's
        // service-specific hyphenation differences (`nsmf-pdusession` vs
        // `nsmf-event-exposure`, `npcf-smpolicycontrol` vs
        // `npcf-am-policy-control`, `nnssf-nsselection`).
        let expected = [
            (NAMF_COMM, "namf-comm"),
            (NAMF_EVTS, "namf-evts"),
            (NAMF_MT, "namf-mt"),
            (NAMF_LOC, "namf-loc"),
            (NSMF_PDUSESSION, "nsmf-pdusession"),
            (NSMF_EVENTEXPOSURE, "nsmf-event-exposure"),
            (NNF_NFM, "nnrf-nfm"),
            (NNF_DISC, "nnrf-disc"),
            (NNRF_NFM, "nnrf-nfm"),
            (NNRF_DISC, "nnrf-disc"),
            (NNRF_OAUTH2, "nnrf-oauth2"),
            (NAUSF_AUTH, "nausf-auth"),
            (NUDM_SDM, "nudm-sdm"),
            (NUDM_UECM, "nudm-uecm"),
            (NUDM_UEAU, "nudm-ueau"),
            (NUDM_EE, "nudm-ee"),
            (NUDM_PP, "nudm-pp"),
            (NPCF_POLICYAUTHORIZATION, "npcf-policyauthorization"),
            (NPCF_AM_POLICY_CONTROL, "npcf-am-policy-control"),
            (NPCF_SMPOLICYCONTROL, "npcf-smpolicycontrol"),
            (NSNSSF_NSSELECTION, "nnssf-nsselection"),
            (NNSSF_NSSELECTION, "nnssf-nsselection"),
            (NUDR_DR, "nudr-dr"),
        ];

        for (actual, spec_spelling) in expected {
            assert_eq!(actual, spec_spelling);
            assert!(
                actual
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "service identifier '{actual}' must be lowercase ASCII slug"
            );
        }
    }
}
