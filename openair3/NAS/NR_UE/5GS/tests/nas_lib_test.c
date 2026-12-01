/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#include <arpa/inet.h>
#include "common/utils/LOG/log.h"
#include "common/utils/ds/byte_array.h"
#include "RegistrationAccept.h"
#include "fgs_service_request.h"
#include "fgmm_service_accept.h"
#include "fgmm_service_reject.h"
#include "fgmm_registration_reject.h"
#include "fgmm_authentication_failure.h"
#include "FGSNASSecurityModeReject.h"
#include "fgmm_authentication_reject.h"
#include "fgmm_configuration_update_command.h"
#include "PduSessionEstablishRequest.h"
#include "PduSessionEstablishmentAccept.h"
#include "PduSessionModificationCommand.h"
#include "PduSessionModificationComplete.h"
#include "PortManagementInformationContainer.h"
#include "nr_nas_msg.h"
#include "nr_nas_tsn.h"

configmodule_interface_t *uniqCfg = NULL;

/**
 * @brief Equality check for NAS Service Request enc/dec
 */
/** @brief Test regression of NAS Registration Accept decoding
 *         This test verifies that the NAS Registration Accept message
 *         is correctly decoded. It decodes a message as it received from
 *         the OAI CN5G and compares the output with the expected Registration Accept structure.
 *         The purpose of this regression test is to ensure that changes
 *         to the NAS decoder do not break the existing decoding behavior with OAI CN5G */
static void test_regression_registration_accept(void)
{
  // Registration Accept message
  registration_accept_msg orig = {
      .guti = malloc_or_fail(sizeof(*orig.guti)),
      .result = 0x01,
      .nas_allowed_nssai[0].sst = 0x01,
      .nas_allowed_nssai[1].sst = 0x02,
      .nas_allowed_nssai[2].sst = 0x03,
      .num_allowed_slices = 3,
      .config_nssai[0].sst = 0x01,
      .config_nssai[1].sst = 0x02,
      .config_nssai[2].sst = 0x03,
      .num_configured_slices = 3,
  };

  orig.guti->guti.typeofidentity = FGS_MOBILE_IDENTITY_5G_GUTI;
  orig.guti->guti.amfpointer = 0x01;
  orig.guti->guti.amfregionid = 0x02;
  orig.guti->guti.amfsetid = 0x01;
  orig.guti->guti.mccdigit1 = 0x00;
  orig.guti->guti.mccdigit2 = 0x00;
  orig.guti->guti.mccdigit3 = 0x01;
  orig.guti->guti.mncdigit1 = 0x00;
  orig.guti->guti.mncdigit2 = 0x01;
  orig.guti->guti.mncdigit3 = 0x0F;
  orig.guti->guti.tmsi = 0xb0207806;
  orig.guti->guti.spare = 0b1111;
  orig.guti->guti.oddeven = 0;

  // Encoded Registration Accept message from OAI CN5G
  uint8_t cn5g_msg[] = {0x01, 0x01, // Registration Result
                        0x77, 0x00, 0x0B, 0xF2, 0x00, 0xF1, 0x10, // 5G-GUTI
                        0x02, 0x00, 0x41, 0xB0, 0x20, 0x78, 0x06, // 5G-GUTI
                        0x15, 0x06, 0x01, 0x01, 0x01, 0x02, 0x01, 0x03, // Allowed N-NSSAI
                        0x31, 0x06, 0x01, 0x01, 0x01, 0x02, 0x01, 0x03}; // Configured N-NSSAI

  // Decode NAS Registration Accept
  int encoded_length;
  registration_accept_msg decoded = {0};
  byte_array_t ba = {.buf = cn5g_msg, .len = sizeof(cn5g_msg)};
  encoded_length = decode_registration_accept(&decoded, ba);
  AssertFatal(encoded_length >= 0, "encode_fgs_service_request() failed\n");

  // Compare the raw encoded buffer with expected encoded data
  bool ret = eq_fgmm_registration_accept(&orig, &decoded);
  AssertFatal(ret, "Encoding mismatch!\n");

  // Free dynamic allocated memory
  free_fgmm_registration_accept(&orig);
  free_fgmm_registration_accept(&decoded);

  // The same message cut inside the 5G-GUTI IE (cn5g_msg[2] to [15]) is rejected
  for (size_t len = 3; len < 16; len++) {
    registration_accept_msg truncated = {0};
    byte_array_t ba_truncated = {.buf = cn5g_msg, .len = len};
    int ret = decode_registration_accept(&truncated, ba_truncated);
    AssertFatal(ret < 0, "decode_registration_accept() accepted the message cut to %zu octets\n", len);
    free_fgmm_registration_accept(&truncated);
  }

  // A 5G-GUTI IE carrying another type of identity (here SUCI) is rejected
  uint8_t not_guti[sizeof(cn5g_msg)];
  memcpy(not_guti, cn5g_msg, sizeof(not_guti));
  not_guti[5] = (not_guti[5] & ~0x07) | FGS_MOBILE_IDENTITY_SUCI;
  registration_accept_msg wrong_type = {0};
  int dec = decode_registration_accept(&wrong_type, (byte_array_t){.buf = not_guti, .len = sizeof(not_guti)});
  AssertFatal(dec < 0, "decode_registration_accept() accepted a 5G-GUTI IE with type of identity SUCI\n");
  free_fgmm_registration_accept(&wrong_type);
}

/**
 * @brief Test NAS Service Request enc/dec
 */
static void test_service_request(void)
{
  // Dummy NAS Service Request message
  uint16_t amf_set_id = 0x48;
  uint16_t amf_pointer = 0x34;
  uint32_t tmsi = 0x56789ABC;
  uint8_t container_data[] = {0xde, 0xad, 0xbe};
  fgs_service_request_msg_t original_msg = {
      .naskeysetidentifier = {.tsc = NAS_KEY_SET_IDENTIFIER_NATIVE, .naskeysetidentifier = NAS_KEY_SET_IDENTIFIER_NOT_AVAILABLE},
      .serviceType = SERVICE_TYPE_DATA,
      .fiveg_s_tmsi = {.digit1 = DIGIT1,
                       .typeofidentity = FGS_MOBILE_IDENTITY_5GS_TMSI,
                       .amfsetid = amf_set_id,
                       .amfpointer = amf_pointer,
                       .tmsi = tmsi},
      .has_uplink_data_status = true,
      .uplink_data_status = {[2] = PDU_SESSION_ACTIVE},
      .has_pdu_session_status = true,
      .pdu_session_status = {[2] = PDU_SESSION_ACTIVE, [4] = PDU_SESSION_ACTIVE},
      .fgsnasmessagecontainer = NULL};

  original_msg.fgsnasmessagecontainer = calloc_or_fail(1, sizeof(*original_msg.fgsnasmessagecontainer));
  FGCNasMessageContainer *nas_container = original_msg.fgsnasmessagecontainer;
  OctetString *nas_container_contents = &nas_container->nasmessagecontainercontents;
  nas_container_contents->value = calloc_or_fail(sizeof(container_data), sizeof(*nas_container_contents->value));
  memcpy(nas_container_contents->value, container_data, sizeof(container_data));
  nas_container_contents->length = sizeof(container_data);

  uint8_t expected_encoded_data[] = {0x17,
                                     0x00,
                                     0x07,
                                     0xF4,
                                     (amf_set_id >> 2) & 0xFF,
                                     (amf_set_id << 6) | (amf_pointer & 0x3F),
                                     (tmsi >> 24) & 0xFF,
                                     (tmsi >> 16) & 0xFF,
                                     (tmsi >> 8) & 0xFF,
                                     tmsi & 0xFF,
                                     IEI_UPLINK_DATA_STATUS,
                                     0x02,
                                     0x04,
                                     0x00,
                                     IEI_PDU_SESSION_STATUS,
                                     0x02,
                                     0x14,
                                     0x00,
                                     IEI_FGS_NAS_MESSAGE_CONTAINER,
                                     0x00,
                                     0x03,
                                     0xde,
                                     0xad,
                                     0xbe,
                                     IEI_UE_REQUEST_TYPE,
                                     0x01,
                                     0x00};
  int encoded_service_request_len = sizeof(expected_encoded_data) - 3;

  // Buffer
  uint8_t buffer[64];
  memset(buffer, 0, sizeof(buffer));

  // Encode NAS Service Request
  int encoded_length = encode_fgs_service_request(buffer, &original_msg, sizeof(buffer));
  AssertFatal(encoded_length >= 0, "encode_fgs_service_request() failed\n");
  AssertFatal(encoded_length == encoded_service_request_len, "Unexpected encoded SERVICE REQUEST length\n");

  // Compare the raw encoded buffer with expected encoded data, excluding the skipped optional IE.
  AssertFatal(memcmp(buffer, expected_encoded_data, encoded_length) == 0, "Encoding mismatch!\n");

  // Decode NAS Service Request
  fgs_service_request_msg_t decoded_service_request = {0};
  int decoded_length = decode_fgs_service_request(&decoded_service_request, expected_encoded_data, sizeof(expected_encoded_data));
  AssertFatal(decoded_length == sizeof(expected_encoded_data), "decode_fgs_service_request() failed\n");

  // Compare original and decoded messages
  AssertFatal(eq_fgs_service_request(&original_msg, &decoded_service_request),
              "test_service_request() failed: original and decoded messages do not match\n");
  free_fgs_service_request(&decoded_service_request);
  free_fgs_service_request(&original_msg);

  // Each bitmap keeps its first occurrence, even if that occurrence is malformed.
  // clang-format off
  uint8_t duplicate_enc[] = {
      0x17, 0x00, 0x07, 0xF4, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, // Mandatory fields
      IEI_UPLINK_DATA_STATUS, 2, 0x04, 0x80, // PSI 2 and 15
      IEI_UPLINK_DATA_STATUS, 2, 0x10, 0x00, // Repeat with PSI 4
      IEI_PDU_SESSION_STATUS, 1, 0x10, // Malformed status
      IEI_PDU_SESSION_STATUS, 2, 0x10, 0x00, // Repeat with PSI 4
      IEI_FGS_NAS_MESSAGE_CONTAINER, 0, 3, 0xde, 0xad, 0xbe,
  };
  // clang-format on
  const uint8_t uplink_status[MAX_NUM_PSI] = {[2] = PDU_SESSION_ACTIVE, [15] = PDU_SESSION_ACTIVE};
  fgs_service_request_msg_t dec_duplicate = {0};
  AssertFatal(decode_fgs_service_request(&dec_duplicate, duplicate_enc, sizeof(duplicate_enc)) == sizeof(duplicate_enc),
              "Service Request: duplicate bitmap length mismatch\n");
  AssertFatal(!dec_duplicate.has_pdu_session_status, "Service Request: malformed first PDU session status must remain absent\n");
  AssertFatal(
      dec_duplicate.has_uplink_data_status && memcmp(dec_duplicate.uplink_data_status, uplink_status, sizeof(uplink_status)) == 0,
      "Service Request: first uplink data status mismatch\n");
  AssertFatal(dec_duplicate.fgsnasmessagecontainer, "Service Request: missing NAS message container after duplicate bitmaps\n");
  const OctetString *contents = &dec_duplicate.fgsnasmessagecontainer->nasmessagecontainercontents;
  AssertFatal(contents->length == sizeof(container_data) && memcmp(contents->value, container_data, sizeof(container_data)) == 0,
              "Service Request: NAS message container mismatch\n");
  free_fgs_service_request(&dec_duplicate);
}

/**
 * @brief Test NAS Service Accept enc/dec
 */
static void test_service_accept(void)
{
  // Dummy NAS Service Accept message
  fgs_service_accept_msg_t orig = {
      .has_psi_status = true,
      .has_psi_res = true,
      .num_errors = 1,
      .t3448 = malloc_or_fail(sizeof(*orig.t3448)),
  };
  orig.psi_status[1] = PDU_SESSION_ACTIVE;
  orig.psi_status[2] = PDU_SESSION_INACTIVE;
  orig.psi_status[3] = PDU_SESSION_ACTIVE;
  orig.psi_res[1] = REACTIVATION_FAILED;
  orig.psi_res[2] = REACTIVATION_SUCCESS;
  orig.cause[0].cause = Illegal_UE;
  orig.cause[0].pdu_session_id = 1;
  orig.t3448->value = 16;
  orig.t3448->unit = TWO_SECONDS;

  // Expected encoded data
  uint8_t expected_enc[] = {0x50, 0x02, 0x0a, 0x00, 0x26, 0x02, 0x02, 0x00, 0x72, 0x00, 0x00, 0x01, 0x03, 0x6B, 0x01, 0x10};
  uint16_t len_status = 2;
  expected_enc[9] = (len_status >> 8) & 0xFF;
  expected_enc[10] = len_status & 0xFF;

  // Buffer
  uint8_t buf[64] = {0};
  byte_array_t buffer = {.buf = &buf[0], .len = sizeof(expected_enc)};

  // Encode NAS Service Accept
  int encoded_length = encode_fgs_service_accept(&buffer, &orig);
  AssertFatal(encoded_length == sizeofArray(expected_enc), "encode_fgs_service_accept() failed\n");

  // Compare the raw encoded buffer with expected encoded data
  AssertFatal(memcmp(buffer.buf, expected_enc, buffer.len) == 0, "Encoding mismatch!\n");

  // Decode NAS Service Accept
  fgs_service_accept_msg_t dec = {0};
  int decoded_length = decode_fgs_service_accept(&dec, &buffer);
  AssertFatal(decoded_length >= 0, "decode_fgs_service_accept() failed\n");

  // Compare original and decoded messages
  AssertFatal(eq_service_accept(&orig, &dec), "test_service_accept() failed: original and decoded messages do not match\n");
  free_fgs_service_accept(&dec);
  free_fgs_service_accept(&orig);

  // The same message cut inside the PDU session reactivation result error cause IE (expected_enc[8] to [12])
  // or the T3448 value IE (expected_enc[13] to [15]) is rejected
  const size_t truncated_len[] = {9, 10, 11, 12, 14, 15};
  for (size_t i = 0; i < sizeofArray(truncated_len); i++) {
    byte_array_t truncated = {.buf = expected_enc, .len = truncated_len[i]};
    fgs_service_accept_msg_t dec_truncated = {0};
    AssertFatal(decode_fgs_service_accept(&dec_truncated, &truncated) < 0,
                "decode_fgs_service_accept() accepted the message cut to %zu octets\n",
                truncated_len[i]);
    free_fgs_service_accept(&dec_truncated);
  }

  // EAP message IE, which encode_fgs_service_accept() doesn't encode
  const uint8_t eap[] = {0x01, 0x02, 0x00, 0x04};
  uint8_t eap_enc[] = {IEI_EAPMSG, 0x00, 0x04, 0x01, 0x02, 0x00, 0x04};
  byte_array_t eap_ba = {.buf = eap_enc, .len = sizeof(eap_enc)};
  fgs_service_accept_msg_t dec_eap = {0};
  AssertFatal(decode_fgs_service_accept(&dec_eap, &eap_ba) == sizeof(eap_enc), "decode_fgs_service_accept() failed\n");
  AssertFatal(dec_eap.eap_msg.len == sizeof(eap) && memcmp(dec_eap.eap_msg.buf, eap, sizeof(eap)) == 0,
              "Service Accept: EAP message mismatch\n");
  free_fgs_service_accept(&dec_eap);

  // A malformed first reactivation result stays absent, while a later malformed status leaves the first status intact.
  // clang-format off
  uint8_t duplicate_enc[] = {
      IEI_PDU_SESSION_STATUS, 2, 0x02, 0x80, // PSI 1 and 15
      IEI_PDU_SESSION_STATUS, 1, 0x04, // Malformed repeat
      IEI_PDU_SESSION_REACT_RESULT, 0, // Malformed result
      IEI_PDU_SESSION_REACT_RESULT, 2, 0x04, 0x00, // Well-formed repeat
      IEI_T3448_VALUE, 1, 0x21,
  };
  // clang-format on
  const uint8_t status[MAX_NUM_PSI] = {[1] = PDU_SESSION_ACTIVE, [15] = PDU_SESSION_ACTIVE};
  byte_array_t duplicate = {.buf = duplicate_enc, .len = sizeof(duplicate_enc)};
  fgs_service_accept_msg_t dec_duplicate = {0};
  AssertFatal(decode_fgs_service_accept(&dec_duplicate, &duplicate) == sizeof(duplicate_enc),
              "Service Accept: duplicate bitmap length mismatch\n");
  AssertFatal(!dec_duplicate.has_psi_res, "Service Accept: malformed first reactivation result must remain absent\n");
  AssertFatal(dec_duplicate.has_psi_status && memcmp(dec_duplicate.psi_status, status, sizeof(status)) == 0,
              "Service Accept: first PDU session status mismatch\n");
  AssertFatal(dec_duplicate.t3448 && dec_duplicate.t3448->unit == ONE_MINUTE && dec_duplicate.t3448->value == 1,
              "Service Accept: T3448 mismatch after duplicate bitmaps\n");
  free_fgs_service_accept(&dec_duplicate);
}

/** @brief Test NAS Service Reject enc/dec */
static void test_service_reject(void)
{
  // Dummy NAS Service Reject message
  fgs_service_reject_msg_t orig = {
      .cause = Illegal_UE,
      .has_psi_status = true,
      .t3446 = malloc_or_fail(sizeof(*orig.t3446)),
      .t3448 = malloc_or_fail(sizeof(*orig.t3448)),
  };
  orig.psi_status[1] = PDU_SESSION_INACTIVE; // PDU Session 1
  orig.psi_status[2] = PDU_SESSION_ACTIVE; // PDU Session 2
  orig.t3446->value = 10;
  orig.t3446->unit = TWO_SECONDS;
  orig.t3448->value = 1;
  orig.t3448->unit = ONE_MINUTE;

  // Expected encoded data
  uint8_t expected_enc[] = {0x03, 0x50, 0x02, 0x04, 0x00, 0x5F, 0x01, 0x0A, 0x6B, 0x01, 0x21};

  // Buffer
  uint8_t buf[64] = {0};
  byte_array_t buffer = {.buf = &buf[0], .len = sizeof(expected_enc)};

  // Encode NAS Service Reject
  int encoded_length = encode_fgs_service_reject(&buffer, &orig);
  AssertFatal(encoded_length == sizeofArray(expected_enc), "encode_fgs_service_reject() failed: %d != %ld\n", encoded_length, sizeofArray(expected_enc));

  // Compare the raw encoded buffer with expected encoded data
  AssertFatal(memcmp(buffer.buf, expected_enc, buffer.len) == 0, "Encoding mismatch!\n");

  // Decode NAS Service Reject
  fgs_service_reject_msg_t dec = {0};
  int decoded_length = decode_fgs_service_reject(&dec, &buffer);
  AssertFatal(decoded_length >= 0, "decode_fgs_service_reject() failed\n");

  // Compare original and decoded messages
  AssertFatal(eq_service_reject(&orig, &dec), "test_service_reject() failed: original and decoded messages do not match\n");
  free_fgs_service_reject(&dec);
  free_fgs_service_reject(&orig);

  // The same message cut inside the T3346 value IE (expected_enc[5] to [7]) or the T3448 value IE (expected_enc[8] to [10])
  // is rejected
  const size_t truncated_len[] = {6, 7, 9, 10};
  for (size_t i = 0; i < sizeofArray(truncated_len); i++) {
    byte_array_t truncated = {.buf = expected_enc, .len = truncated_len[i]};
    fgs_service_reject_msg_t dec_truncated = {0};
    AssertFatal(decode_fgs_service_reject(&dec_truncated, &truncated) < 0,
                "decode_fgs_service_reject() accepted the message cut to %zu octets\n",
                truncated_len[i]);
    free_fgs_service_reject(&dec_truncated);
  }

  // 5GMM cause, then a CAG information list IE, which encode_fgs_service_reject() doesn't encode: 16 octets announced, 1 present
  uint8_t cag_enc[] = {Illegal_UE, IEI_CAG_INFO_LIST, 0x00, 0x10, 0x01};
  byte_array_t cag_ba = {.buf = cag_enc, .len = sizeof(cag_enc)};
  fgs_service_reject_msg_t dec_cag = {0};
  AssertFatal(decode_fgs_service_reject(&dec_cag, &cag_ba) < 0, "decode_fgs_service_reject() accepted a truncated CAG list\n");
  free_fgs_service_reject(&dec_cag);

  // 5GMM cause, then an EAP message IE
  const uint8_t eap[] = {0x01, 0x02, 0x00, 0x04};
  uint8_t eap_enc[] = {Illegal_UE, IEI_EAPMSG, 0x00, 0x04, 0x01, 0x02, 0x00, 0x04};
  byte_array_t eap_ba = {.buf = eap_enc, .len = sizeof(eap_enc)};
  fgs_service_reject_msg_t dec_eap = {0};
  AssertFatal(decode_fgs_service_reject(&dec_eap, &eap_ba) == sizeof(eap_enc), "decode_fgs_service_reject() failed\n");
  AssertFatal(dec_eap.cause == Illegal_UE, "Service Reject: cause mismatch\n");
  AssertFatal(dec_eap.eap_msg && dec_eap.eap_msg->len == sizeof(eap) && memcmp(dec_eap.eap_msg->buf, eap, sizeof(eap)) == 0,
              "Service Reject: EAP message mismatch\n");
  free_fgs_service_reject(&dec_eap);

  const uint8_t status[MAX_NUM_PSI] = {[1] = PDU_SESSION_ACTIVE, [15] = PDU_SESSION_ACTIVE};
  uint8_t terminal_enc[] = {Illegal_UE, IEI_PDU_SESSION_STATUS, 2, 0x02, 0x80};
  byte_array_t terminal = {.buf = terminal_enc, .len = sizeof(terminal_enc)};
  fgs_service_reject_msg_t dec_terminal = {0};
  AssertFatal(decode_fgs_service_reject(&dec_terminal, &terminal) == sizeof(terminal_enc),
              "Service Reject: terminal bitmap length mismatch\n");
  AssertFatal(dec_terminal.has_psi_status && memcmp(dec_terminal.psi_status, status, sizeof(status)) == 0,
              "Service Reject: terminal PDU session status mismatch\n");
  free_fgs_service_reject(&dec_terminal);

  // An incomplete repeat at the end leaves the first bitmap intact.
  uint8_t repeat_no_length[] = {Illegal_UE, IEI_PDU_SESSION_STATUS, 2, 0x02, 0x80, IEI_PDU_SESSION_STATUS};
  uint8_t repeat_short[] = {Illegal_UE, IEI_PDU_SESSION_STATUS, 2, 0x02, 0x80, IEI_PDU_SESSION_STATUS, 2, 0xff};
  const byte_array_t repeats[] = {
      {.buf = repeat_no_length, .len = sizeof(repeat_no_length)},
      {.buf = repeat_short, .len = sizeof(repeat_short)},
  };
  for (size_t i = 0; i < sizeofArray(repeats); i++) {
    fgs_service_reject_msg_t msg = {0};
    AssertFatal(decode_fgs_service_reject(&msg, &repeats[i]) == (int)repeats[i].len,
                "Service Reject: incomplete repeat length mismatch\n");
    AssertFatal(msg.has_psi_status && memcmp(msg.psi_status, status, sizeof(status)) == 0,
                "Service Reject: incomplete repeat changed the first bitmap\n");
    free_fgs_service_reject(&msg);
  }

  // T3446 must still be decoded after the extension octets, including a length above the known maximum of 32.
  const uint8_t status_lengths[] = {3, 32, 33};
  const uint8_t timer[] = {IEI_T3446_VALUE, 1, 0x0a};
  for (size_t i = 0; i < sizeofArray(status_lengths); i++) {
    const uint8_t len = status_lengths[i];
    uint8_t enc[3 + 33 + sizeof(timer)] = {Illegal_UE, IEI_PDU_SESSION_STATUS, len, 0x02, 0x80};
    const size_t timer_offset = 3 + len;
    memcpy(enc + timer_offset, timer, sizeof(timer));
    byte_array_t with_extensions = {.buf = enc, .len = timer_offset + sizeof(timer)};
    fgs_service_reject_msg_t dec_extended = {0};
    AssertFatal(decode_fgs_service_reject(&dec_extended, &with_extensions) == (int)with_extensions.len,
                "Service Reject: extended bitmap length mismatch for length %u\n",
                len);
    AssertFatal(dec_extended.has_psi_status && memcmp(dec_extended.psi_status, status, sizeof(status)) == 0,
                "Service Reject: extended PDU session status mismatch for length %u\n",
                len);
    AssertFatal(dec_extended.t3446 && dec_extended.t3446->unit == TWO_SECONDS && dec_extended.t3446->value == 10,
                "Service Reject: T3446 mismatch after bitmap of length %u\n",
                len);
    free_fgs_service_reject(&dec_extended);
  }

  // Use exact-size buffers for incomplete tails so sanitizer runs can detect reads past the message.
  uint8_t missing_len[] = {Illegal_UE, IEI_T3446_VALUE, 1, 0x0a, IEI_PDU_SESSION_STATUS};
  uint8_t short_bitmap[] = {Illegal_UE, IEI_T3446_VALUE, 1, 0x0a, IEI_PDU_SESSION_STATUS, 2, 0x02};
  uint8_t short_extensions[] = {Illegal_UE, IEI_T3446_VALUE, 1, 0x0a, IEI_PDU_SESSION_STATUS, 3, 0x02, 0x80};
  const byte_array_t incomplete[] = {
      {.buf = missing_len, .len = sizeof(missing_len)},
      {.buf = short_bitmap, .len = sizeof(short_bitmap)},
      {.buf = short_extensions, .len = sizeof(short_extensions)},
  };
  for (size_t i = 0; i < sizeofArray(incomplete); i++) {
    fgs_service_reject_msg_t dec_incomplete = {0};
    AssertFatal(decode_fgs_service_reject(&dec_incomplete, &incomplete[i]) == (int)incomplete[i].len,
                "Service Reject: incomplete bitmap length mismatch for %zu-byte message\n",
                incomplete[i].len);
    AssertFatal(!dec_incomplete.has_psi_status, "Service Reject: incomplete PDU session status must be absent\n");
    AssertFatal(dec_incomplete.cause == Illegal_UE && dec_incomplete.t3446 && dec_incomplete.t3446->unit == TWO_SECONDS
                    && dec_incomplete.t3446->value == 10,
                "Service Reject: incomplete bitmap must preserve cause and T3446\n");
    free_fgs_service_reject(&dec_incomplete);
  }
}

/** @brief Test NAS Registration Reject enc/dec (plain AMF reject: cause only) */
static void test_registration_reject(void)
{
  fgs_registration_reject_msg_t orig = {
      .cause = Illegal_UE,
  };

  uint8_t expected_enc[] = {0x03};

  uint8_t buf[64] = {0};
  byte_array_t buffer = {.buf = buf, .len = sizeof(expected_enc)};

  int encoded_length = encode_fgs_registration_reject(&buffer, &orig);
  AssertFatal(encoded_length == sizeofArray(expected_enc),
              "encode_fgs_registration_reject() failed: %d != %ld\n",
              encoded_length,
              sizeofArray(expected_enc));
  AssertFatal(memcmp(buffer.buf, expected_enc, buffer.len) == 0, "Encoding mismatch!\n");

  fgs_registration_reject_msg_t dec = {0};
  int decoded_length = decode_fgs_registration_reject(&dec, &buffer);
  AssertFatal(decoded_length >= 0, "decode_fgs_registration_reject() failed\n");
  AssertFatal(eq_registration_reject(&orig, &dec),
              "test_registration_reject() failed: original and decoded messages do not match\n");
  free_fgs_registration_reject(&dec);
}

/** @brief Test NAS Authentication Failure enc/dec */
static void test_auth_failure(void)
{
  // Dummy NAS Authentication Failure message
  uint8_t afp[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
  const fgmm_auth_failure_t orig = {
      .cause = Synch_failure,
      .authentication_failure_param.len = 6,
      .authentication_failure_param.buf = afp,
  };

  // Expected encoded data
  uint8_t expected_enc[] = {0x15, 0x30, 0x06, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06};

  // Buffer
  uint8_t buf[16] = {0};
  byte_array_t buffer = {.buf = buf, .len = sizeof(buf)};

  // Encode
  int encoded_length = encode_fgmm_auth_failure(&buffer, &orig);
  AssertFatal(encoded_length == sizeofArray(expected_enc), "encode_fgmm_auth_failure() failed\n");

  // Compare the raw encoded buffer with expected encoded data
  AssertFatal(memcmp(buffer.buf, expected_enc, encoded_length) == 0, "Encoding mismatch!\n");

  // Decode
  fgmm_auth_failure_t dec = {0};
  int decoded_length = decode_fgmm_auth_failure(&dec, &buffer);
  AssertFatal(decoded_length >= 0, "decode_fgmm_auth_failure() failed\n");

  // Compare original and decoded messages
  AssertFatal(eq_fgmm_auth_failure(&orig, &dec), "test_auth_failure() failed: original and decoded messages do not match\n");
  free_fgmm_auth_failure(&dec);
}

/** @brief Test NAS Security Mode Reject enc/dec */
static void test_security_mode_reject(void)
{
  // Dummy NAS Security Mode Reject message
  const fgs_security_mode_reject_msg orig = {
      .cause = Illegal_UE,
  };

  // Expected encoded data
  uint8_t expected_enc[] = {0x03};

  // Buffer
  uint8_t buf[8] = {0};
  byte_array_t buffer = {.buf = buf, .len = sizeof(buf)};

  // Encode
  int encoded_length = encode_fgs_security_mode_reject(&buffer, &orig);
  AssertFatal(encoded_length == sizeofArray(expected_enc), "encode_fgs_security_mode_reject() failed\n");

  // Compare the raw encoded buffer with expected encoded data
  AssertFatal(memcmp(buffer.buf, expected_enc, encoded_length) == 0, "Encoding mismatch!\n");

  // Decode
  fgs_security_mode_reject_msg dec = {0};
  int decoded_length = decode_fgs_security_mode_reject(&dec, &buffer);
  AssertFatal(decoded_length >= 0, "decode_fgs_security_mode_reject() failed\n");

  // Compare original and decoded messages
  AssertFatal(eq_sec_mode_reject(&orig, &dec), "test_sec_mode_reject() failed: original and decoded messages do not match\n");
}

/**
 * @brief Test NAS Authentication Reject enc/dec
 */
static void test_auth_reject(void)
{
  // Dummy NAS Authentication Reject message
  uint8_t dummy_eap_msg[] = {0x12, 0x34, 0x56, 0x78, 0x91, 0x01, 0x23}; // Example EAP message
  fgmm_auth_reject_msg_t orig = {
      .eap_msg.len = sizeof(dummy_eap_msg),
  };
  orig.eap_msg.buf = dummy_eap_msg;

  // Expected encoded data
  uint8_t expected_enc[] = {0x78, 0x00, 0x07, 0x12, 0x34, 0x56, 0x78, 0x91, 0x01, 0x23};

  // Buffer
  uint8_t buf[10] = {0};
  byte_array_t buffer = {.buf = buf, .len = sizeof(buf)};

  // Encode
  int encoded_length = encode_fgmm_auth_reject(&buffer, &orig);
  AssertFatal(encoded_length >= 0, "encode_fgmm_auth_reject() failed\n");

  // Compare the raw encoded buffer with expected encoded data
  AssertFatal(encoded_length == sizeof(expected_enc), "Encoded length mismatch %d != %ld \n", encoded_length, sizeof(expected_enc));
  AssertFatal(memcmp(buffer.buf, expected_enc, encoded_length) == 0, "Encoding mismatch!\n");

  // Decode
  fgmm_auth_reject_msg_t dec = {0};
  uint8_t eap_msg[1500] = {0};
  dec.eap_msg.buf = eap_msg;
  int decoded_length = decode_fgmm_auth_reject(&dec, &buffer);
  AssertFatal(decoded_length >= 0, "decode_fgmm_auth_reject() failed\n");

  // Compare original and decoded messages
  AssertFatal(eq_auth_reject(&orig, &dec), "test_auth_reject() failed: original and decoded messages do not match\n");
}

/** @brief Test the plain 5GMM header enc/dec and the 5GSM header decoder; decoding must fail on a truncated header */
static void test_msg_headers(void)
{
  const fgmm_msg_header_t mm_orig = {
      .ex_protocol_discriminator = FGS_MOBILITY_MANAGEMENT_MESSAGE,
      .security_header_type = PLAIN_5GS_MSG,
      .message_type = FGS_SERVICE_ACCEPT,
  };
  const uint8_t mm_expected[] = {FGS_MOBILITY_MANAGEMENT_MESSAGE, PLAIN_5GS_MSG, FGS_SERVICE_ACCEPT};
  uint8_t mm[sizeof(mm_expected)] = {0};
  AssertFatal(_nas_mm_msg_encode_header(&mm_orig, mm, sizeof(mm)) == sizeof(mm), "_nas_mm_msg_encode_header() failed\n");
  AssertFatal(memcmp(mm, mm_expected, sizeof(mm)) == 0, "Encoding mismatch!\n");
  fgmm_msg_header_t mm_dec = {0};
  AssertFatal(decode_5gmm_msg_header(&mm_dec, mm, sizeof(mm)) == sizeof(mm), "decode_5gmm_msg_header() failed\n");
  AssertFatal(mm_dec.ex_protocol_discriminator == mm_orig.ex_protocol_discriminator
                  && mm_dec.security_header_type == mm_orig.security_header_type && mm_dec.message_type == mm_orig.message_type,
              "5GMM header: original and decoded headers do not match\n");
  AssertFatal(decode_5gmm_msg_header(&mm_dec, mm, sizeof(mm) - 1) < 0, "decode_5gmm_msg_header() accepted a truncated header\n");

  const uint8_t sm[] = {FGS_SESSION_MANAGEMENT_MESSAGE, 1, 0, FGS_PDU_SESSION_ESTABLISHMENT_ACC};
  fgsm_msg_header_t sm_header = {0};
  AssertFatal(decode_5gsm_msg_header(&sm_header, sm, sizeof(sm)) == sizeof(sm)
                  && sm_header.message_type == FGS_PDU_SESSION_ESTABLISHMENT_ACC,
              "decode_5gsm_msg_header() failed\n");
  AssertFatal(decode_5gsm_msg_header(&sm_header, sm, sizeof(sm) - 1) < 0, "decode_5gsm_msg_header() accepted a truncated header\n");
}

/**
 * @brief Test NAS Configuration Update Command enc/dec, with IEs the UE skips
 */
static void test_configuration_update_command(void)
{
  fgmm_configuration_update_command_t orig = {
      .ack_requested = true,
      .guti = calloc_or_fail(1, sizeof(*orig.guti)),
  };
  orig.guti->guti.spare = 0b1111;
  orig.guti->guti.typeofidentity = FGS_MOBILE_IDENTITY_5G_GUTI;
  orig.guti->guti.mccdigit1 = 2;
  orig.guti->guti.mccdigit2 = 0;
  orig.guti->guti.mccdigit3 = 8;
  orig.guti->guti.mncdigit1 = 9;
  orig.guti->guti.mncdigit2 = 9;
  orig.guti->guti.mncdigit3 = 0xf;
  orig.guti->guti.amfregionid = 0x01;
  orig.guti->guti.amfsetid = 0x01;
  orig.guti->guti.amfpointer = 0x01;
  orig.guti->guti.tmsi = 0x12345678;

  uint8_t buf[64] = {0};
  byte_array_t buffer = {.buf = buf, .len = sizeof(buf)};
  int encoded_length = encode_fgmm_configuration_update_command(&buffer, &orig);
  AssertFatal(encoded_length == 1 + 14, "encode_fgmm_configuration_update_command() failed (%d)\n", encoded_length);
  AssertFatal(buf[0] == 0xd1, "Configuration update indication mismatch: 0x%02x\n", buf[0]);

  // IEs not used by the UE (Local time zone, Full name for network) follow the 5G-GUTI: decoding stops there
  const uint8_t unused[] = {0x46, 0x40, 0x43, 0x02, 0xaa, 0xbb};
  memcpy(buf + encoded_length, unused, sizeof(unused));
  buffer.len = encoded_length + sizeof(unused);

  fgmm_configuration_update_command_t dec = {0};
  int decoded_length = decode_fgmm_configuration_update_command(&dec, &buffer);
  AssertFatal(decoded_length == encoded_length, "decode_fgmm_configuration_update_command() failed (%d)\n", decoded_length);
  AssertFatal(eq_fgmm_configuration_update_command(&orig, &dec),
              "test_configuration_update_command() failed: original and decoded messages do not match\n");

  // truncated 5G-GUTI: treated as not present (TS 24.501 7.7.1), the indication is kept
  byte_array_t trunc_buffer = {.buf = buf, .len = encoded_length - 1};
  fgmm_configuration_update_command_t trunc = {0};
  decoded_length = decode_fgmm_configuration_update_command(&trunc, &trunc_buffer);
  AssertFatal(decoded_length == 1, "truncated 5G-GUTI: unexpected decoded length %d\n", decoded_length);
  AssertFatal(trunc.ack_requested && trunc.guti == NULL, "truncated 5G-GUTI not treated as not present\n");

  // syntactically incorrect 5G-GUTI (type of identity SUCI): treated as not present, the indication is kept
  uint8_t bad_guti[1 + 14];
  memcpy(bad_guti, buf, sizeof(bad_guti));
  bad_guti[1 + 3] = 0xf1;
  byte_array_t bad_buffer = {.buf = bad_guti, .len = sizeof(bad_guti)};
  fgmm_configuration_update_command_t bad = {0};
  decoded_length = decode_fgmm_configuration_update_command(&bad, &bad_buffer);
  AssertFatal(decoded_length == 1, "incorrect 5G-GUTI: unexpected decoded length %d\n", decoded_length);
  AssertFatal(bad.ack_requested && !bad.registration_requested && bad.guti == NULL, "incorrect 5G-GUTI not treated as not present\n");

  // repeated IEs: only the first one is handled (TS 24.501 7.6.3)
  uint8_t rep[1 + 1 + 14 + 14];
  rep[0] = buf[0];
  rep[1] = 0xd2; // second Configuration update indication: registration requested
  memcpy(rep + 2, buf + 1, 14);
  memcpy(rep + 2 + 14, buf + 1, 14); // second 5G-GUTI with another TMSI
  rep[sizeof(rep) - 1] ^= 0xff;
  byte_array_t rep_buffer = {.buf = rep, .len = sizeof(rep)};
  fgmm_configuration_update_command_t first = {0};
  decoded_length = decode_fgmm_configuration_update_command(&first, &rep_buffer);
  AssertFatal(decoded_length == 2 + 14, "repeated IEs: unexpected decoded length %d\n", decoded_length);
  AssertFatal(eq_fgmm_configuration_update_command(&orig, &first), "repeated IEs: the first occurrence was not kept\n");

  free_fgmm_configuration_update_command(&first);
  free_fgmm_configuration_update_command(&bad);
  free_fgmm_configuration_update_command(&trunc);
  free_fgmm_configuration_update_command(&dec);
  free_fgmm_configuration_update_command(&orig);
}

/** @brief Test the port management information container (TS 24.501 §9.11.4.27) at the UE: MANAGE PORT COMMAND
 *         decoding (TS 24.539 §8.1.1, §9.2, §9.15), MANAGE PORT COMPLETE encoding (§8.2.1, §9.3 to §9.5), the PMIC in
 *         PDU SESSION ESTABLISHMENT REQUEST, MODIFICATION COMMAND and MODIFICATION COMPLETE, and the two DS-TT seams. */
static void test_manage_port_command(void)
{
  // DS-TT PMIC: MANAGE PORT COMMAND, Set PTP instance list (00E9H) and Set 8000H "MOCK"
  uint8_t command[] = {0x01, 0x00, 0x37, // MANAGE PORT COMMAND, port management list length 55
                       0x03, 0x00, 0xe9, 0x00, 0x29, // Set, PTP instance list, value length 41
                       0x00, 0x27, 0x00, 0x01, // PTP instance length 39, PTP instance ID 1
                       0x00, 0x01, 0x01, 0x01, // PTP profile = IEEE 802.1AS
                       0x00, 0x06, 0x08, 0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x00, 0x01, // defaultDS.clockIdentity
                       0x00, 0x0c, 0x04, 0x00, 0x00, 0x00, 0x01, // defaultDS.domainNumber = 1
                       0x00, 0x0d, 0x04, 0x00, 0x00, 0x01, 0x00, // defaultDS.sdoId = 0x100
                       0x00, 0x0e, 0x01, 0x01, // defaultDS.instanceEnable = TRUE
                       0x00, 0x21, 0x01, 0x01, // portDS.ptpPortEnabled = TRUE
                       0x03, 0x80, 0x00, 0x00, 0x04, 0x4d, 0x4f, 0x43, 0x4b}; // Set, 8000H, "MOCK"
  // DS-TT answer: MANAGE PORT COMPLETE, port update result IE echoing both Set operations
  uint8_t complete[] = {0x02, 0x72, 0x00, 0x35, 0x02, 0x00, 0xe9, 0x29, 0x00, 0x27, 0x00, 0x01, 0x00, 0x01, 0x01,
                        0x01, 0x00, 0x06, 0x08, 0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x00, 0x01, 0x00, 0x0c, 0x04,
                        0x00, 0x00, 0x00, 0x01, 0x00, 0x0d, 0x04, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x01, 0x01,
                        0x00, 0x21, 0x01, 0x01, 0x80, 0x00, 0x04, 0x4d, 0x4f, 0x43, 0x4b, 0x00};
  // DS-TT capability: PORT MANAGEMENT CAPABILITY listing 00E9H and 8000H
  uint8_t capability[] = {0x06, 0x00, 0x04, 0x00, 0xe9, 0x80, 0x00};
  uint8_t ds_tt_mac[] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x38};
  AssertFatal(sizeof(command) == 58 && sizeof(complete) == 57, "test vectors of the wrong size\n");
  const uint8_t *set_ptp_instance_list = &command[3]; // the Set operation on 00E9H, 46 octets
  const uint8_t *ptp_instance_list = &command[8]; // its value, 41 octets

  uint8_t ptp_profile[] = {0x01};
  uint8_t clock_identity[] = {0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x00, 0x01};
  uint8_t domain_number[] = {0x00, 0x00, 0x00, 0x01};
  uint8_t sdo_id[] = {0x00, 0x00, 0x01, 0x00};
  uint8_t enabled[] = {0x01};
  uint8_t marker[] = {0x4d, 0x4f, 0x43, 0x4b};
  ptp_instance_param_t params[] = {{PTP_PARAM_PTP_PROFILE, {sizeof(ptp_profile), ptp_profile}},
                                   {PTP_PARAM_CLOCK_IDENTITY, {sizeof(clock_identity), clock_identity}},
                                   {PTP_PARAM_DOMAIN_NUMBER, {sizeof(domain_number), domain_number}},
                                   {PTP_PARAM_SDO_ID, {sizeof(sdo_id), sdo_id}},
                                   {PTP_PARAM_INSTANCE_ENABLE, {sizeof(enabled), enabled}},
                                   {PTP_PARAM_PTP_PORT_ENABLED, {sizeof(enabled), enabled}}};
  ptp_instance_t instance = {.id = 1, .num_params = sizeofArray(params), .params = params};
  pms_operation_t ops[] = {{.code = PMS_OP_SET_PARAMETER,
                            .name = PMS_PARAM_PTP_INSTANCE_LIST,
                            .value = {.len = 41, .buf = &command[8]},
                            .num_instances = 1,
                            .instances = &instance},
                           {.code = PMS_OP_SET_PARAMETER, .name = 0x8000, .value = {sizeof(marker), marker}}};
  manage_port_command_msg_t orig = {.num_ops = sizeofArray(ops), .ops = ops};

  // Decode the MANAGE PORT COMMAND
  manage_port_command_msg_t dec = {0};
  int decoded = decode_manage_port_command(&dec, command, sizeof(command));
  AssertFatal(decoded == sizeof(command), "decode_manage_port_command() failed: %d != %zu\n", decoded, sizeof(command));
  AssertFatal(eq_manage_port_command(&orig, &dec),
              "test_manage_port_command() failed: original and decoded messages do not match\n");
  const ptp_instance_param_t *sdo = get_ptp_instance_param(&dec.ops[0].instances[0], PTP_PARAM_SDO_ID);
  AssertFatal(sdo && sdo->value.len == 4 && ((sdo->value.buf[2] << 8) | sdo->value.buf[3]) == 0x100,
              "sdoId not decoded as 0x100\n");
  free_manage_port_command(&dec);

  // Malformed MANAGE PORT COMMANDs are ignored as a whole, nothing decoded (TS 24.539 §7.2.1, §7.3, §7.4)
  uint8_t bad[sizeof(command)];
  AssertFatal(decode_manage_port_command(&dec, command, 0) < 0 && dec.num_ops == 0, "empty container not ignored\n");
  memcpy(bad, command, sizeof(command));
  bad[0] = 0x02; // MANAGE PORT COMPLETE is not a command
  AssertFatal(decode_manage_port_command(&dec, bad, sizeof(bad)) < 0 && dec.num_ops == 0, "wrong message type not ignored\n");
  memcpy(bad, command, sizeof(command));
  bad[2] = 0x38; // port management list length one more than the octets present
  AssertFatal(decode_manage_port_command(&dec, bad, sizeof(bad)) < 0 && dec.num_ops == 0, "list length +1 not ignored\n");
  memcpy(bad, command, sizeof(command));
  bad[9] = 0x28; // PTP instance length overruns the port parameter value
  AssertFatal(decode_manage_port_command(&dec, bad, sizeof(bad)) < 0 && dec.num_ops == 0, "PTP instance overrun not ignored\n");
  memcpy(bad, command, sizeof(command));
  bad[18] = 0x09; // defaultDS.clockIdentity with length 9
  AssertFatal(decode_manage_port_command(&dec, bad, sizeof(bad)) < 0 && dec.num_ops == 0, "clockIdentity length 9 not ignored\n");

  // A Set on an empty PTP instance list decodes without instances (TS 24.539 §9.15: 3 octets minimum)
  uint8_t empty_list[] = {0x01, 0x00, 0x05, 0x03, 0x00, 0xe9, 0x00, 0x00};
  decoded = decode_manage_port_command(&dec, empty_list, sizeof(empty_list));
  AssertFatal(decoded == sizeof(empty_list) && dec.num_ops == 1 && dec.ops[0].num_instances == 0, "empty PTP instance list\n");
  free_manage_port_command(&dec);

  // MANAGE PORT COMPLETE with an error entry (TS 24.539 §9.5): 2-octet IE length, 1-octet value length and cause
  manage_port_complete_msg_t answer = {
      .num_updates = 1,
      .updates = (port_param_update_t[]){{.name = 0x8000, .value = {sizeof(marker), marker}}},
      .num_update_errors = 1,
      .update_errors = (port_param_error_t[]){{.name = 0x0001, .cause = PMS_CAUSE_PARAMETER_NOT_SUPPORTED}},
  };
  uint8_t answer_enc[] = {0x02, 0x72, 0x00, 0x0c, 0x01, 0x80, 0x00, 0x04, 0x4d, 0x4f, 0x43, 0x4b, 0x01, 0x00, 0x01, 0x01};
  uint8_t buf[512] = {0};
  AssertFatal(get_len_manage_port_complete(&answer) == sizeof(answer_enc), "get_len_manage_port_complete() mismatch\n");
  int encoded = encode_manage_port_complete(&answer, buf, sizeof(buf));
  AssertFatal(encoded == sizeof(answer_enc), "encode_manage_port_complete() failed: %d != %zu\n", encoded, sizeof(answer_enc));
  AssertFatal(memcmp(buf, answer_enc, encoded) == 0, "MANAGE PORT COMPLETE encoding mismatch!\n");
  AssertFatal(encode_manage_port_complete(&answer, buf, sizeof(answer_enc) - 1) < 0, "short buffer not refused\n");
  // A 256-octet value goes to the extended port update contents; the IE length covers them (TS 24.539 §9.5)
  uint8_t value_256[256] = {0};
  manage_port_complete_msg_t answer_ext = {
      .num_updates = 1,
      .updates = (port_param_update_t[]){{.name = 0x8001, .value = {sizeof(value_256), value_256}}}};
  uint8_t answer_ext_head[] = {0x02, 0x72, 0x01, 0x08, 0x00, 0x00, 0x01, 0x04, 0x80, 0x01, 0x01, 0x00};
  AssertFatal(get_len_manage_port_complete(&answer_ext) == sizeof(answer_ext_head) + sizeof(value_256), "extended length\n");
  encoded = encode_manage_port_complete(&answer_ext, buf, sizeof(buf));
  AssertFatal(encoded == sizeof(answer_ext_head) + sizeof(value_256), "extended port update length %d\n", encoded);
  AssertFatal(memcmp(buf, answer_ext_head, sizeof(answer_ext_head)) == 0, "extended port update encoding mismatch!\n");

  // Seam dstt_get_establishment_info(): DS-TT MAC and PORT MANAGEMENT CAPABILITY, only for an Ethernet session with the flag on
  nr_ue_nas_t *nas = calloc_or_fail(1, sizeof(*nas));
  pdu_session_config_t pdu = {.id = 2, .type = PDU_SESSION_TYPE_ETHER, .tpmic = true};
  dstt_establishment_info_t info = {0};
  AssertFatal(dstt_get_establishment_info(nas, &pdu, &info), "dstt_get_establishment_info() failed\n");
  AssertFatal(memcmp(info.mac, ds_tt_mac, sizeof(ds_tt_mac)) == 0, "DS-TT MAC mismatch!\n");
  AssertFatal(info.pmic.len == sizeof(capability) && memcmp(info.pmic.buf, capability, sizeof(capability)) == 0,
              "PORT MANAGEMENT CAPABILITY encoding mismatch!\n");
  dstt_establishment_info_t none = {0};
  pdu_session_config_t pdu_off = pdu;
  pdu_off.tpmic = false;
  AssertFatal(!dstt_get_establishment_info(nas, &pdu_off, &none) && none.pmic.len == 0, "DS-TT info with the flag off\n");
  pdu_session_config_t pdu_ipv4 = pdu;
  pdu_ipv4.type = PDU_SESSION_TYPE_IPV4;
  AssertFatal(!dstt_get_establishment_info(nas, &pdu_ipv4, &none) && none.pmic.len == 0, "DS-TT info on an IPv4 session\n");

  // PDU SESSION ESTABLISHMENT REQUEST with 5GSM capability (TPMIC), DS-TT MAC and PMIC (TS 24.501 Table 8.3.1.1.1)
  pdu_session_establishment_request_msg req = {
      .protocoldiscriminator = FGS_SESSION_MANAGEMENT_MESSAGE,
      .pdusessionid = 2,
      .pti = 1,
      .pdusessionestblishmsgtype = FGS_PDU_SESSION_ESTABLISHMENT_REQ,
      .maxdatarate = 0xffff,
      .pdusessiontype = 0x90 | PDU_SESSION_TYPE_ETHER,
      .fgsm_capability = FGSM_CAPABILITY_TPMIC,
      .fgsm_capability_present = true,
      .dstt_mac_present = true,
      .pmic = info.pmic,
      .pmic_present = true,
  };
  memcpy(req.dstt_mac, info.mac, sizeof(req.dstt_mac));
  uint8_t req_enc[] = {0x2e, 0x02, 0x01, 0xc1, 0xff, 0xff, 0x95, // header, max data rate, PDU session type Ethernet
                       0x28, 0x01, 0x80, // 5GSM capability, TPMIC = 1
                       0x6e, 0x06, 0x02, 0x00, 0x00, 0x00, 0x00, 0x38, // DS-TT Ethernet port MAC address
                       0x74, 0x00, 0x07, 0x06, 0x00, 0x04, 0x00, 0xe9, 0x80, 0x00}; // PMIC
  memset(buf, 0, sizeof(buf));
  AssertFatal(get_len_pdu_session_establishment_request(&req) == sizeof(req_enc), "get_len_pdu_session_establishment_request()\n");
  encoded = encode_pdu_session_establishment_request(&req, buf, sizeof(buf));
  AssertFatal(encoded == sizeof(req_enc),
              "encode_pdu_session_establishment_request() failed: %d != %zu\n",
              encoded,
              sizeof(req_enc));
  AssertFatal(memcmp(buf, req_enc, encoded) == 0, "PDU SESSION ESTABLISHMENT REQUEST encoding mismatch!\n");
  AssertFatal(encode_pdu_session_establishment_request(&req, buf, sizeof(req_enc) - 1) < 0, "short buffer not refused\n");
  req.pmic.len = 4; // TLV-E 8-65538 in this message: 5 octets of contents at least
  AssertFatal(encode_pdu_session_establishment_request(&req, buf, sizeof(buf)) < 0, "4-octet PMIC not refused\n");
  free_byte_array(info.pmic);

  // PDU SESSION MODIFICATION COMMAND body: PMIC 0x74, then an unknown TLV IE (1F) that is skipped (TS 24.501 §7.6.1)
  uint8_t mod_cmd[3 + sizeof(command) + 3] = {0x74, 0x00, 0x3a};
  memcpy(&mod_cmd[3], command, sizeof(command));
  memcpy(&mod_cmd[3 + sizeof(command)], (uint8_t[]){0x1f, 0x01, 0x00}, 3);
  pdu_session_modification_command_msg_t psmc = {0};
  decoded = decode_pdu_session_modification_command(&psmc, mod_cmd, sizeof(mod_cmd));
  AssertFatal(decoded == sizeof(mod_cmd),
              "decode_pdu_session_modification_command() failed: %d != %zu\n",
              decoded,
              sizeof(mod_cmd));
  AssertFatal(psmc.pmic_present && psmc.pmic.len == sizeof(command) && memcmp(psmc.pmic.buf, command, sizeof(command)) == 0,
              "PMIC in PDU SESSION MODIFICATION COMMAND mismatch!\n");
  // An empty PMIC is syntactically incorrect and treated as not present (TS 24.501 §7.7.1)
  pdu_session_modification_command_msg_t psmc_empty = {0};
  uint8_t mod_cmd_empty[] = {0x74, 0x00, 0x00};
  decoded = decode_pdu_session_modification_command(&psmc_empty, mod_cmd_empty, sizeof(mod_cmd_empty));
  AssertFatal(decoded == sizeof(mod_cmd_empty) && !psmc_empty.pmic_present, "empty PMIC not treated as absent\n");
  // A PMIC longer than the message is refused, as a truncated QoS rules IE or Session-AMBR is
  uint8_t mod_cmd_trunc[2 + 3 + sizeof(command) - 1] = {0x59, 0x1a, 0x74, 0x00, 0x3a};
  memcpy(&mod_cmd_trunc[5], command, sizeof(command) - 1);
  pdu_session_modification_command_msg_t psmc_trunc = {0};
  decoded = decode_pdu_session_modification_command(&psmc_trunc, mod_cmd_trunc, sizeof(mod_cmd_trunc));
  AssertFatal(decoded < 0 && !psmc_trunc.pmic_present, "truncated PMIC accepted\n");
  free_pdu_session_modification_command(&psmc_trunc);
  // A repeated IE: only the first counts, and decoding advances by each IE's own length (TS 24.501 §7.6.3)
  uint8_t mod_cmd_rep[] = {0x7b, 0x00, 0x01, 0xaa, 0x7b, 0x00, 0x02, 0xbb, 0xcc, 0x59, 0x1a};
  pdu_session_modification_command_msg_t psmc_rep = {0};
  decoded = decode_pdu_session_modification_command(&psmc_rep, mod_cmd_rep, sizeof(mod_cmd_rep));
  AssertFatal(decoded == sizeof(mod_cmd_rep) && psmc_rep.ext_pp_present && psmc_rep.ext_pp_ie.length == 1 && psmc_rep.cause_present,
              "repeated extended protocol configuration options\n");

  // Hold the decoded set for PDU session 2 (TPMIC set), refuse a malformed one without touching what is held
  nas->pdu_tsn[2].tpmic = true;
  const manage_port_command_msg_t *held = nr_nas_tsn_hold_port_command(nas, 2, &psmc.pmic);
  AssertFatal(held && held == nas->pdu_tsn[2].port_command && eq_manage_port_command(&orig, held),
              "nr_nas_tsn_hold_port_command() failed\n");
  memcpy(bad, command, sizeof(command));
  bad[2] = 0x38;
  byte_array_t bad_pmic = {.len = sizeof(bad), .buf = bad};
  AssertFatal(!nr_nas_tsn_hold_port_command(nas, 2, &bad_pmic) && eq_manage_port_command(&orig, nas->pdu_tsn[2].port_command),
              "malformed PMIC changed the held set\n");
  AssertFatal(!nr_nas_tsn_hold_port_command(nas, 3, &psmc.pmic) && !nas->pdu_tsn[3].port_command,
              "PMIC held for a PDU session without TPMIC\n");
  free_pdu_session_modification_command(&psmc);

  // Seam dstt_manage_port(): MANAGE PORT COMPLETE echoing the held set
  byte_array_t pmic_complete = {0};
  AssertFatal(dstt_manage_port(nas, 2, held, &pmic_complete), "dstt_manage_port() failed\n");
  AssertFatal(pmic_complete.len == sizeof(complete) && memcmp(pmic_complete.buf, complete, sizeof(complete)) == 0,
              "MANAGE PORT COMPLETE from dstt_manage_port() mismatch!\n");

  // Get capabilities, Read 00E9H (set in the same command), Read 0001H (not supported), Read 8000H (no value), Set 00E9H:
  // answered in the port management capability, port status and port update result IEs (TS 24.539 §5.2.1.3 a) b) d))
  uint8_t read_cmd[3 + 1 + 3 * 3 + 46] = {0x01, 0x00, 0x38, 0x01, 0x02, 0x00, 0xe9, 0x02, 0x00, 0x01, 0x02, 0x80, 0x00};
  memcpy(&read_cmd[13], set_ptp_instance_list, 46);
  uint8_t read_complete[1 + 7 + 3 + 53 + 3 + 46] = {0x02,
                                                    0x70,
                                                    0x00,
                                                    0x04,
                                                    0x00,
                                                    0xe9,
                                                    0x80,
                                                    0x00, // capability
                                                    0x71,
                                                    0x00,
                                                    0x35,
                                                    0x01,
                                                    0x00,
                                                    0xe9,
                                                    0x00,
                                                    0x29}; // port status
  memcpy(&read_complete[16], ptp_instance_list, 41);
  memcpy(&read_complete[57], (uint8_t[]){0x02, 0x00, 0x01, 0x01, 0x80, 0x00, 0x03}, 7); // not supported, unavailable
  memcpy(&read_complete[64], (uint8_t[]){0x72, 0x00, 0x2e, 0x01, 0x00, 0xe9, 0x29}, 7); // port update result
  memcpy(&read_complete[71], ptp_instance_list, 41);
  read_complete[112] = 0x00;
  AssertFatal(decode_manage_port_command(&dec, read_cmd, sizeof(read_cmd)) == sizeof(read_cmd) && dec.num_ops == 5,
              "read command\n");
  byte_array_t read_answer = {0};
  AssertFatal(dstt_manage_port(nas, 2, &dec, &read_answer), "dstt_manage_port() failed on Get capabilities and Read\n");
  AssertFatal(read_answer.len == sizeof(read_complete) && memcmp(read_answer.buf, read_complete, sizeof(read_complete)) == 0,
              "MANAGE PORT COMPLETE with capability and port status mismatch!\n");
  free_byte_array(read_answer);
  free_manage_port_command(&dec);

  // A command beyond the old UE limits (10 operations) is decoded and answered whole, here with 10 errors (cause 01H)
  uint8_t many[3 + 10 * 6] = {0x01, 0x00, 10 * 6};
  uint8_t many_complete[4 + 2 + 10 * 3] = {0x02, 0x72, 0x00, 2 + 10 * 3, 0x00, 10};
  for (int i = 0; i < 10; i++) {
    memcpy(&many[3 + 6 * i], (uint8_t[]){PMS_OP_SET_PARAMETER, 0x80, 0x01 + i, 0x00, 0x01, 0x00}, 6);
    memcpy(&many_complete[6 + 3 * i], (uint8_t[]){0x80, 0x01 + i, PMS_CAUSE_PARAMETER_NOT_SUPPORTED}, 3);
  }
  AssertFatal(decode_manage_port_command(&dec, many, sizeof(many)) == sizeof(many) && dec.num_ops == 10, "10 operations\n");
  byte_array_t many_answer = {0};
  AssertFatal(dstt_manage_port(nas, 2, &dec, &many_answer), "dstt_manage_port() failed on 10 operations\n");
  AssertFatal(many_answer.len == sizeof(many_complete) && memcmp(many_answer.buf, many_complete, sizeof(many_complete)) == 0,
              "MANAGE PORT COMPLETE for 10 operations mismatch!\n");
  free_byte_array(many_answer);
  free_manage_port_command(&dec);

  // PDU SESSION MODIFICATION COMPLETE with PMIC 0x74 (TS 24.501 Table 8.3.10.1.1)
  pdu_session_modification_complete_msg mod_complete = {
      .protocoldiscriminator = FGS_SESSION_MANAGEMENT_MESSAGE,
      .pdusessionid = 2,
      .pti = 0,
      .pdusessionmodificationcompletemsgtype = FGS_PDU_SESSION_MODIFICATION_COMPLETE,
      .pmic = pmic_complete,
      .pmic_present = true,
  };
  uint8_t mod_complete_enc[4 + 3 + sizeof(complete)] = {0x2e, 0x02, 0x00, 0xcc, 0x74, 0x00, 0x39};
  memcpy(&mod_complete_enc[7], complete, sizeof(complete));
  memset(buf, 0, sizeof(buf));
  AssertFatal(get_len_pdu_session_modification_complete(&mod_complete) == sizeof(mod_complete_enc),
              "get_len_pdu_session_modification_complete()\n");
  encoded = encode_pdu_session_modification_complete(&mod_complete, buf, sizeof(buf));
  AssertFatal(encoded == sizeof(mod_complete_enc), "encode_pdu_session_modification_complete() failed: %d\n", encoded);
  AssertFatal(memcmp(buf, mod_complete_enc, encoded) == 0, "PDU SESSION MODIFICATION COMPLETE encoding mismatch!\n");
  AssertFatal(encode_pdu_session_modification_complete(&mod_complete, buf, sizeof(mod_complete_enc) - 1) < 0,
              "short buffer not refused\n");

  // Reset drops the held set and TPMIC (establishment or release of the PDU session)
  free_byte_array(pmic_complete);
  nr_nas_tsn_reset_session(nas, 2);
  AssertFatal(!nas->pdu_tsn[2].port_command && !nas->pdu_tsn[2].tpmic, "nr_nas_tsn_reset_session() failed\n");
  free(nas);
}

/** @brief Test PDU SESSION MODIFICATION COMMAND decoding (TS 24.501 §8.3.9) of IEs whose lengths do not fit */
static void test_pdu_session_modification_command(void)
{
  // QoS rules IE with one "delete existing QoS rule" (QRI 1, length 1, operation code 010), then 5GSM cause
  uint8_t rules[] = {0x7a, 0x00, 0x04, 0x01, 0x00, 0x01, 0x40, 0x59, 0x1a};
  pdu_session_modification_command_msg_t msg = {0};
  int decoded = decode_pdu_session_modification_command(&msg, rules, sizeof(rules));
  AssertFatal(decoded == sizeof(rules), "decode_pdu_session_modification_command() failed: %d\n", decoded);
  AssertFatal(msg.qos_rules_present && msg.qos_rules.num_rules == 1 && msg.qos_rules.rule[0].id == 1
                  && msg.qos_rules.rule[0].oc == ROC_DELETE_QOS_RULE && msg.cause_present && msg.cause == 0x1a,
              "test_pdu_session_modification_command() failed: QoS rules or cause mismatch\n");

  // A QoS rule of length 0xFFFF in a 4-octet IE: the IE is ignored (TS 24.501 §7.7.1), decoding resumes after it
  uint8_t long_rule[] = {0x7a, 0x00, 0x04, 0x01, 0xff, 0xff, 0x40, 0x59, 0x1a};
  pdu_session_modification_command_msg_t msg_long = {0};
  decoded = decode_pdu_session_modification_command(&msg_long, long_rule, sizeof(long_rule));
  AssertFatal(decoded == sizeof(long_rule) && !msg_long.qos_rules_present && msg_long.cause_present && msg_long.cause == 0x1a,
              "QoS rule longer than its IE not ignored\n");

  // A QoS rules IE longer than the message is refused
  pdu_session_modification_command_msg_t msg_trunc = {0};
  AssertFatal(decode_pdu_session_modification_command(&msg_trunc, rules, 6) < 0, "truncated QoS rules IE accepted\n");

  // A repeated QoS rules IE: only the first is decoded (TS 24.501 §7.6.3)
  uint8_t repeated[] = {0x7a, 0x00, 0x04, 0x01, 0x00, 0x01, 0x40, 0x7a, 0x00, 0x04, 0x02, 0x00, 0x01, 0x40};
  pdu_session_modification_command_msg_t msg_rep = {0};
  decoded = decode_pdu_session_modification_command(&msg_rep, repeated, sizeof(repeated));
  AssertFatal(decoded == sizeof(repeated) && msg_rep.qos_rules.num_rules == 1 && msg_rep.qos_rules.rule[0].id == 1
                  && msg_rep.qos_rules.length == 4,
              "repeated QoS rules IE\n");

  // Session-AMBR (TS 24.501 §9.11.4.14): length 6, DL unit 6 rate 100, UL unit 6 rate 50; a repeated one is ignored
  uint8_t ambr[] = {0x2a, 0x06, 0x06, 0x00, 0x64, 0x06, 0x00, 0x32, 0x2a, 0x06, 0x06, 0x00, 0x01, 0x06, 0x00, 0x01};
  pdu_session_modification_command_msg_t msg_ambr = {0};
  decoded = decode_pdu_session_modification_command(&msg_ambr, ambr, sizeof(ambr));
  AssertFatal(decoded == sizeof(ambr) && msg_ambr.sess_ambr_present && msg_ambr.sess_ambr.unit_dl == 6
                  && msg_ambr.sess_ambr.sess_dl == 100 && msg_ambr.sess_ambr.unit_ul == 6 && msg_ambr.sess_ambr.sess_ul == 50,
              "Session-AMBR mismatch\n");
  // A Session-AMBR of length 4 is ignored and the next IE decoded; one longer than the message is refused
  uint8_t ambr_len4[] = {0x2a, 0x04, 0x06, 0x00, 0x64, 0x06, 0x59, 0x1a};
  pdu_session_modification_command_msg_t msg_ambr4 = {0};
  decoded = decode_pdu_session_modification_command(&msg_ambr4, ambr_len4, sizeof(ambr_len4));
  AssertFatal(decoded == sizeof(ambr_len4) && !msg_ambr4.sess_ambr_present && msg_ambr4.cause_present && msg_ambr4.cause == 0x1a,
              "Session-AMBR of length 4 not ignored\n");
  pdu_session_modification_command_msg_t msg_ambr_trunc = {0};
  AssertFatal(decode_pdu_session_modification_command(&msg_ambr_trunc, ambr, 5) < 0, "truncated Session-AMBR accepted\n");
}

int main()
{
  // Initialize logging system
  logInit();
  // Set logging level for NAS to show INFO messages
  set_log(NAS, OAILOG_DEBUG);
  // Tests list
  test_regression_registration_accept();
  test_service_request();
  test_service_accept();
  test_service_reject();
  test_registration_reject();
  test_auth_failure();
  test_auth_reject();
  test_security_mode_reject();
  test_msg_headers();
  test_configuration_update_command();
  test_manage_port_command();
  test_pdu_session_modification_command();
  return 0;
}
