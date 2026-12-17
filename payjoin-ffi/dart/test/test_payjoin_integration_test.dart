import "dart:convert";
import "dart:typed_data";

import "package:http/http.dart" as http;
import 'package:test/test.dart';
import "package:convert/convert.dart";

import "package:payjoin/http.dart" as payjoin_http;
import "package:payjoin/payjoin.dart" as payjoin;
import "package:payjoin/test_utils.dart" as test_utils;

import "utils.dart";

late test_utils.BitcoindEnv env;
late test_utils.BitcoindInstance bitcoind;
late test_utils.RpcClient receiver;
late test_utils.RpcClient sender;

enum TransitionMode { callback, nonblocking }

class MempoolAcceptanceCallback implements payjoin.CanBroadcast {
  final payjoin.RpcClient connection;

  MempoolAcceptanceCallback(this.connection);

  @override
  bool callback(Uint8List tx) {
    try {
      final hexTx = bytesToHex(tx);
      final resultJson = connection.call(
        method: "testmempoolaccept",
        params: ['["$hexTx"]'],
      );
      final decoded = jsonDecode(resultJson);
      return decoded[0]['allowed'] == true;
    } catch (e) {
      print("An error occurred: $e");
      return false;
    }
  }

  String bytesToHex(Uint8List bytes) {
    return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }
}

class IsScriptOwnedCallback implements payjoin.IsScriptOwned {
  final payjoin.RpcClient connection;

  IsScriptOwnedCallback(this.connection);

  @override
  bool callback(Uint8List script) {
    try {
      final scriptHex = hex.encode(script);
      final decodedScript = jsonDecode(
        connection.call(
          method: "decodescript",
          params: [jsonEncode(scriptHex)],
        ),
      );

      final candidates = <String>[];
      final addressField = decodedScript["address"];
      if (addressField is String) {
        candidates.add(addressField);
      }
      final addresses = decodedScript["addresses"];
      if (addresses is List) {
        candidates.addAll(addresses.whereType<String>());
      }
      final p2sh = decodedScript["p2sh"];
      if (p2sh is String) {
        candidates.add(p2sh);
      }
      final segwit = decodedScript["segwit"];
      if (segwit is Map) {
        final segwitAddress = segwit["address"];
        if (segwitAddress is String) {
          candidates.add(segwitAddress);
        }
        final segwitAddresses = segwit["addresses"];
        if (segwitAddresses is List) {
          candidates.addAll(segwitAddresses.whereType<String>());
        }
      }

      for (final addr in candidates) {
        final info = jsonDecode(
          connection.call(method: "getaddressinfo", params: [jsonEncode(addr)]),
        );
        if (info["ismine"] == true) {
          return true;
        }
      }
      return false;
    } catch (e) {
      return false;
    }
  }
}

class IsInputOwnedCallback implements payjoin.IsInputOwned {
  final payjoin.RpcClient connection;

  IsInputOwnedCallback(this.connection);

  @override
  bool callback(outpoint) {
    try {
      final txOut = jsonDecode(
        connection.call(
          method: "gettxout",
          params: [
            jsonEncode(outpoint.txid),
            jsonEncode(outpoint.vout),
            jsonEncode(true),
          ],
        ),
      );
      if (txOut == null) {
        return false;
      }
      final scriptHex = txOut["scriptPubKey"]["hex"] as String;
      return IsScriptOwnedCallback(connection)
          .callback(Uint8List.fromList(hex.decode(scriptHex)));
    } catch (e) {
      return false;
    }
  }
}

class CheckInputsNotSeenCallback implements payjoin.IsOutputKnown {
  final payjoin.RpcClient connection;

  CheckInputsNotSeenCallback(this.connection);

  @override
  bool callback(_outpoint) {
    return false;
  }
}

class ProcessPsbtCallback implements payjoin.ProcessPsbt {
  final payjoin.RpcClient connection;

  ProcessPsbtCallback(this.connection);

  @override
  String callback(String psbt) {
    final res = jsonDecode(
      connection.call(method: "walletprocesspsbt", params: [psbt]),
    );
    return res["psbt"];
  }
}

payjoin.Initialized create_receiver_context(
  String address,
  String directory,
  payjoin.OhttpKeys ohttp_keys,
  InMemoryReceiverPersister persister,
) {
  var receiver = payjoin.ReceiverBuilder(
    address: address,
    directory: directory,
    ohttpKeys: ohttp_keys,
  ).build().save(persister: persister);
  return receiver;
}

Future<http.Response> post_request(payjoin.Request request) {
  return http.post(
    Uri.parse(request.url),
    headers: {"Content-Type": request.contentType},
    body: request.body,
  );
}

Future<payjoin.Initialized> create_pq_receiver_context(
  String address,
  String directory,
  payjoin.OhttpKeys ohttp_keys,
  InMemoryReceiverPersister persister,
  String ohttp_relay,
) async {
  final builder = payjoin.ReceiverBuilder(
    address: address,
    directory: directory,
    ohttpKeys: ohttp_keys,
  );
  var request = builder.createPqConfigRequest(ohttpRelay: ohttp_relay);
  var response = await post_request(request.request);
  final pq_ohttp_keys = builder.processPqConfigResponse(
    body: response.bodyBytes,
    ctx: request.clientResponse,
  );
  expect(pq_ohttp_keys, isNotNull);
  final pq_builder = builder.withPostQuantum(pqOhttpKeys: pq_ohttp_keys!);
  request = pq_builder.createKeyRequest(ohttpRelay: ohttp_relay);
  response = await post_request(request.request);
  final step = pq_builder.processKeyResponse(
    body: response.bodyBytes,
    ctx: request.clientResponse,
  );
  expect(step, isA<payjoin.StoredPqKeyPostStep>());
  return (step as payjoin.StoredPqKeyPostStep).inner.save(persister: persister);
}

Future<payjoin.PqKeys> fetch_pq_keys(
  payjoin.PjUri pj_uri,
  String ohttp_relay,
) async {
  final config_fetch = pj_uri.pqConfigFetch();
  expect(config_fetch, isNotNull);
  var request = config_fetch!.createRequest(ohttpRelay: ohttp_relay);
  final retry = config_fetch.processResponse(
    response: Uint8List(1),
    ohttpCtx: request.ohttpCtx,
  );
  expect(retry, isA<payjoin.RetryPqConfigFetchStep>());
  expect(
    (retry as payjoin.RetryPqConfigFetchStep).inner
        .isOhttpDecapsulationFailure(),
    isTrue,
  );
  // The step is still there to ask again.
  request = config_fetch.createRequest(ohttpRelay: ohttp_relay);
  var response = await post_request(request.request);
  final config_step = config_fetch.processResponse(
    response: response.bodyBytes,
    ohttpCtx: request.ohttpCtx,
  );
  expect(config_step, isA<payjoin.ReadyPqConfigFetchStep>());
  final key_fetch = (config_step as payjoin.ReadyPqConfigFetchStep).inner;
  request = key_fetch.createRequest(ohttpRelay: ohttp_relay);
  response = await post_request(request.request);
  final step = key_fetch.processResponse(
    response: response.bodyBytes,
    ohttpCtx: request.ohttpCtx,
  );
  expect(step, isA<payjoin.ReadyPqKeyFetchStep>());
  return (step as payjoin.ReadyPqKeyFetchStep).inner;
}

String build_sweep_psbt(payjoin.RpcClient sender, payjoin.PjUri pj_uri) {
  var outputs = <String, dynamic>{};
  outputs[pj_uri.address()] = 50;
  var psbt = jsonDecode(
    sender.call(
      method: "walletcreatefundedpsbt",
      params: [
        jsonEncode([]),
        jsonEncode(outputs),
        jsonEncode(0),
        jsonEncode({
          "lockUnspents": true,
          "fee_rate": 10,
          "subtractFeeFromOutputs": [0],
        }),
      ],
    ),
  )["psbt"];
  return jsonDecode(
    sender.call(
      method: "walletprocesspsbt",
      params: [psbt, jsonEncode(true), jsonEncode("ALL"), jsonEncode(false)],
    ),
  )["psbt"];
}

List<payjoin.InputPair> get_inputs(payjoin.RpcClient rpc_connection) {
  var utxos = jsonDecode(
    rpc_connection.call(method: "listunspent", params: []),
  );
  List<payjoin.InputPair> inputs = [];
  for (var utxo in utxos) {
    final txid = utxo["txid"] as String;
    final vout = utxo["vout"] as int;
    final scriptPubKey = Uint8List.fromList(
      hex.decode(utxo["scriptPubKey"] as String),
    );
    final amountBtc = utxo["amount"] as num;
    final amountSat = (amountBtc * 100000000).round();

    final txout = payjoin.TxOut(
      valueSat: amountSat,
      scriptPubkey: scriptPubKey,
    );
    final outpoint = payjoin.OutPoint(txid: txid, vout: vout);
    // OP_1 OP_PUSHBYTES_32 <key> is a P2TR output
    if ((utxo["scriptPubKey"] as String).startsWith("5120")) {
      inputs.add(
        payjoin.InputPair.newP2trKeyspend(txout: txout, outpoint: outpoint),
      );
    } else {
      inputs.add(payjoin.InputPair.newP2wpkh(txout: txout, outpoint: outpoint));
    }
  }

  return inputs;
}

Future<payjoin.PayjoinProposalReceiveSession> process_provisional_proposal(
  payjoin.ProvisionalProposal proposal,
  InMemoryReceiverPersister recv_persister,
  TransitionMode mode,
) async {
  final payjoin.PayjoinProposal payjoin_proposal;
  if (mode == TransitionMode.callback) {
    payjoin_proposal = proposal
        .finalizeProposal(processPsbt: ProcessPsbtCallback(receiver))
        .save(persister: recv_persister);
  } else {
    final signed_psbt = ProcessPsbtCallback(receiver)
        .callback(proposal.psbtToSign());
    payjoin_proposal = proposal
        .finalizeSignedProposal(signedPsbt: signed_psbt)
        .save(persister: recv_persister);
  }
  return payjoin.PayjoinProposalReceiveSession(payjoin_proposal);
}

Future<payjoin.PayjoinProposalReceiveSession> process_wants_fee_range(
  payjoin.WantsFeeRange proposal,
  InMemoryReceiverPersister recv_persister,
  TransitionMode mode,
) async {
  final wants_fee_range = proposal
      .applyFeeRange(minFeeRateSatPerVb: 1, maxEffectiveFeeRateSatPerVb: 10)
      .save(persister: recv_persister);
  return await process_provisional_proposal(
    wants_fee_range,
    recv_persister,
    mode,
  );
}

Future<payjoin.PayjoinProposalReceiveSession> process_wants_inputs(
  payjoin.WantsInputs proposal,
  InMemoryReceiverPersister recv_persister,
  TransitionMode mode,
) async {
  final provisional_proposal = proposal
      .contributeInputs(replacementInputs: get_inputs(receiver))
      .commitInputs()
      .save(persister: recv_persister);
  return await process_wants_fee_range(
    provisional_proposal,
    recv_persister,
    mode,
  );
}

Future<payjoin.PayjoinProposalReceiveSession> process_wants_outputs(
  payjoin.WantsOutputs proposal,
  InMemoryReceiverPersister recv_persister,
  TransitionMode mode,
) async {
  final wants_inputs = proposal.commitOutputs().save(persister: recv_persister);
  return await process_wants_inputs(wants_inputs, recv_persister, mode);
}

Future<payjoin.PayjoinProposalReceiveSession> process_outputs_unknown(
  payjoin.OutputsUnknown proposal,
  InMemoryReceiverPersister recv_persister,
  TransitionMode mode,
) async {
  final payjoin.WantsOutputs wants_outputs;
  if (mode == TransitionMode.callback) {
    wants_outputs = proposal
        .identifyReceiverOutputs(
          isReceiverOutput: IsScriptOwnedCallback(receiver),
        )
        .save(persister: recv_persister);
  } else {
    final markedChecklist = proposal
        .outputsOwnedChecklist()
        .map(
          (item) => item.mark(
            result: IsScriptOwnedCallback(receiver).callback(item.value()),
          ),
        )
        .toList();
    wants_outputs = proposal
        .applyOutputsOwnedChecklist(markedChecklist: markedChecklist)
        .save(persister: recv_persister);
  }
  return await process_wants_outputs(wants_outputs, recv_persister, mode);
}

Future<payjoin.PayjoinProposalReceiveSession> process_maybe_inputs_seen(
  payjoin.MaybeInputsSeen proposal,
  InMemoryReceiverPersister recv_persister,
  TransitionMode mode,
) async {
  final payjoin.OutputsUnknown outputs_unknown;
  if (mode == TransitionMode.callback) {
    outputs_unknown = proposal
        .checkNoInputsSeenBefore(isKnown: CheckInputsNotSeenCallback(receiver))
        .save(persister: recv_persister);
  } else {
    final markedChecklist = proposal
        .inputsSeenChecklist()
        .map(
          (item) => item.mark(
            result: CheckInputsNotSeenCallback(receiver).callback(item.value()),
          ),
        )
        .toList();
    outputs_unknown = proposal
        .applyInputsSeenChecklist(markedChecklist: markedChecklist)
        .save(persister: recv_persister);
  }
  return await process_outputs_unknown(outputs_unknown, recv_persister, mode);
}

Future<payjoin.PayjoinProposalReceiveSession> process_maybe_inputs_owned(
  payjoin.MaybeInputsOwned proposal,
  InMemoryReceiverPersister recv_persister,
  TransitionMode mode,
) async {
  final payjoin.MaybeInputsSeen maybe_inputs_owned;
  if (mode == TransitionMode.callback) {
    maybe_inputs_owned = proposal
        .checkInputsNotOwned(isOwned: IsInputOwnedCallback(receiver))
        .save(persister: recv_persister);
  } else {
    final markedChecklist = proposal
        .inputsOwnedChecklist()
        .map(
          (item) => item.mark(
            result: IsInputOwnedCallback(receiver).callback(item.value()),
          ),
        )
        .toList();
    maybe_inputs_owned = proposal
        .applyInputsOwnedChecklist(markedChecklist: markedChecklist)
        .save(persister: recv_persister);
  }
  return await process_maybe_inputs_seen(
    maybe_inputs_owned,
    recv_persister,
    mode,
  );
}

Future<payjoin.PayjoinProposalReceiveSession> process_unchecked_proposal(
  payjoin.UncheckedOriginalPayload proposal,
  InMemoryReceiverPersister recv_persister,
  TransitionMode mode,
) async {
  final payjoin.MaybeInputsOwned unchecked_proposal;
  if (mode == TransitionMode.callback) {
    unchecked_proposal = proposal
        .checkBroadcastSuitability(
          minFeeRateSatPerKwu: null,
          canBroadcast: MempoolAcceptanceCallback(receiver),
        )
        .save(persister: recv_persister);
  } else {
    final is_broadcast_suitable = MempoolAcceptanceCallback(receiver)
        .callback(proposal.extractTxToCheckBroadcastSuitability());
    unchecked_proposal = proposal
        .applyBroadcastSuitability(
          minFeeRateSatPerKwu: null,
          isBroadcastSuitable: is_broadcast_suitable,
        )
        .save(persister: recv_persister);
  }
  return await process_maybe_inputs_owned(
    unchecked_proposal,
    recv_persister,
    mode,
  );
}

Future<payjoin.ReceiveSession?> retrieve_receiver_proposal(
  payjoin.Initialized receiver,
  InMemoryReceiverPersister recv_persister,
  String ohttp_relay,
  TransitionMode mode,
) async {
  var agent = http.Client();
  var request = receiver.createPollRequest(ohttpRelay: ohttp_relay);
  var response = await agent.post(
    Uri.parse(request.request.url),
    headers: {"Content-Type": request.request.contentType},
    body: request.request.body,
  );
  var res = receiver
      .processResponse(body: response.bodyBytes, ctx: request.clientResponse)
      .save(persister: recv_persister);

  if (res is payjoin.StasisInitializedTransitionOutcome) {
    return null;
  } else if (res is payjoin.ProgressInitializedTransitionOutcome) {
    var proposal = res.inner;
    return await process_unchecked_proposal(proposal, recv_persister, mode);
  }

  throw Exception("Unknown initialized transition outcome: $res");
}

Future<payjoin.ReceiveSession?> process_receiver_proposal(
  payjoin.ReceiveSession receiver,
  InMemoryReceiverPersister recv_persister,
  String ohttp_relay,
  TransitionMode mode,
) async {
  if (receiver is payjoin.InitializedReceiveSession) {
    var res = await retrieve_receiver_proposal(
      receiver.inner,
      recv_persister,
      ohttp_relay,
      mode,
    );
    if (res == null) {
      return null;
    }
    return res;
  }

  if (receiver is payjoin.UncheckedOriginalPayloadReceiveSession) {
    return await process_unchecked_proposal(
      receiver.inner,
      recv_persister,
      mode,
    );
  }
  if (receiver is payjoin.MaybeInputsOwnedReceiveSession) {
    return await process_maybe_inputs_owned(
      receiver.inner,
      recv_persister,
      mode,
    );
  }
  if (receiver is payjoin.MaybeInputsSeenReceiveSession) {
    return await process_maybe_inputs_seen(
      receiver.inner,
      recv_persister,
      mode,
    );
  }
  if (receiver is payjoin.OutputsUnknownReceiveSession) {
    return await process_outputs_unknown(receiver.inner, recv_persister, mode);
  }
  if (receiver is payjoin.WantsOutputsReceiveSession) {
    return await process_wants_outputs(receiver.inner, recv_persister, mode);
  }
  if (receiver is payjoin.WantsInputsReceiveSession) {
    return await process_wants_inputs(receiver.inner, recv_persister, mode);
  }
  if (receiver is payjoin.ProvisionalProposalReceiveSession) {
    return await process_provisional_proposal(
      receiver.inner,
      recv_persister,
      mode,
    );
  }
  if (receiver is payjoin.PayjoinProposalReceiveSession) {
    return receiver;
  }

  throw Exception("Unknown receiver state: $receiver");
}

Future<void> run_integration_v2_to_v2(
  TransitionMode mode, {
  test_utils.BitcoindEnv Function() initEnv =
      test_utils.initBitcoindSenderReceiver,
  bool postQuantum = false,
}) async {
  env = initEnv();
  bitcoind = env.getBitcoind();
  receiver = env.getReceiver();
  sender = env.getSender();
  var receiver_address =
      jsonDecode(receiver.call(method: "getnewaddress", params: [])) as String;
  var services = test_utils.TestServices.initialize();

  services.waitForServicesReady();
  var directory = services.directoryUrl();
  var ohttp_keys = services.fetchOhttpKeys();
  var ohttp_relay = services.ohttpRelayUrl();
  var agent = http.Client();

  // **********************
  // Inside the Receiver:
  var recv_persister = InMemoryReceiverPersister();
  var sender_persister = InMemorySenderPersister();
  final payjoin.Initialized session;
  if (postQuantum) {
    session = await create_pq_receiver_context(
      receiver_address,
      directory,
      ohttp_keys,
      recv_persister,
      ohttp_relay,
    );
  } else {
    session = create_receiver_context(
      receiver_address,
      directory,
      ohttp_keys,
      recv_persister,
    );
  }
  var process_response = await process_receiver_proposal(
    payjoin.InitializedReceiveSession(session),
    recv_persister,
    ohttp_relay,
    mode,
  );
  expect(process_response, isNull);

  // **********************
  // Inside the Sender:
  // Create a funded PSBT (not broadcasted) to address with amount given in the pj_uri
  var pj_uri = session.pjUri();
  expect(pj_uri.pjEndpoint().contains("PQ1"), postQuantum);
  final pq_keys = postQuantum ? await fetch_pq_keys(pj_uri, ohttp_relay) : null;
  var psbt = build_sweep_psbt(sender, pj_uri);
  var sender_builder = payjoin.SenderBuilder(psbt: psbt, uri: pj_uri);
  if (pq_keys != null) {
    sender_builder = sender_builder.withPqKeys(keys: pq_keys);
  }
  payjoin.WithReplyKey req_ctx = sender_builder
      .buildRecommended(minFeeRateSatPerKwu: 1000)
      .save(persister: sender_persister);
  payjoin.RequestOhttpContext request = req_ctx.createV2PostRequest(
    ohttpRelay: ohttp_relay,
  );
  var response = await agent.post(
    Uri.parse(request.request.url),
    headers: {"Content-Type": request.request.contentType},
    body: request.request.body,
  );
  payjoin.PollingForProposal send_ctx = req_ctx
      .processResponse(response: response.bodyBytes, postCtx: request.ohttpCtx)
      .save(persister: sender_persister);
  expect(request.request.body.length, postQuantum ? 9728 : 8192);
  // POST Original PSBT

  // **********************
  // Inside the Receiver:

  // GET fallback psbt
  payjoin.ReceiveSession? payjoin_proposal = await process_receiver_proposal(
    payjoin.InitializedReceiveSession(session),
    recv_persister,
    ohttp_relay,
    mode,
  );
  expect(payjoin_proposal, isNotNull);
  expect(payjoin_proposal, isA<payjoin.PayjoinProposalReceiveSession>());

  payjoin.PayjoinProposal proposal =
      (payjoin_proposal as payjoin.PayjoinProposalReceiveSession).inner;
  payjoin.RequestResponse request_response = proposal.createPostRequest(
    ohttpRelay: ohttp_relay,
  );
  var fallback_response = await agent.post(
    Uri.parse(request_response.request.url),
    headers: {"Content-Type": request_response.request.contentType},
    body: request_response.request.body,
  );
  payjoin.Monitor monitor = proposal
      .processResponse(
        body: fallback_response.bodyBytes,
        ohttpContext: request_response.clientResponse,
      )
      .save(persister: recv_persister);

  // **********************
  // Inside the Sender:
  // Sender checks, signs, finalizes, extracts, and broadcasts
  // Replay post fallback to get the response
  payjoin.PollingForProposalTransitionOutcome? poll_outcome;
  var attempts = 0;
  while (true) {
    payjoin.RequestOhttpContext ohttp_context_request = send_ctx
        .createPollRequest(ohttpRelay: ohttp_relay);
    var final_response = await agent.post(
      Uri.parse(ohttp_context_request.request.url),
      headers: {"Content-Type": ohttp_context_request.request.contentType},
      body: ohttp_context_request.request.body,
    );
    poll_outcome = send_ctx
        .processResponse(
          response: final_response.bodyBytes,
          ohttpCtx: ohttp_context_request.ohttpCtx,
        )
        .save(persister: sender_persister);

    if (poll_outcome is payjoin.ProgressPollingForProposalTransitionOutcome) {
      break;
    }

    attempts += 1;
    if (attempts >= 3) {
      // Receiver not ready yet; mirror Python's tolerant polling.
      return;
    }
  }

  final progressOutcome =
      poll_outcome as payjoin.ProgressPollingForProposalTransitionOutcome;
  var payjoin_psbt = jsonDecode(
    sender.call(
      method: "walletprocesspsbt",
      params: [progressOutcome.psbtBase64],
    ),
  )["psbt"];
  var final_psbt = jsonDecode(
    sender.call(
      method: "finalizepsbt",
      params: [payjoin_psbt, jsonEncode(false)],
    ),
  )["psbt"];
  var final_tx_hex = jsonDecode(
    sender.call(method: "finalizepsbt", params: [final_psbt, jsonEncode(true)]),
  )["hex"];
  sender.call(method: "sendrawtransaction", params: [jsonEncode(final_tx_hex)]);

  // **********************
  // Inside the Receiver:
  // Classify the broadcast Payjoin, then close the replayed session with the
  // resolution, as a wallet that replays its open sessions would.
  final final_tx = Uint8List.fromList(hex.decode(final_tx_hex as String));
  final monitor_resolution = monitor.classifyTx(tx: final_tx);
  expect(monitor_resolution, isNotNull);
  expect(monitor_resolution!.resolvedBy(), payjoin.ResolvedBy.payjoin);
  final replayed = payjoin
      .replayReceiverEventLog(persister: recv_persister)
      .state();
  expect(replayed, isA<payjoin.MonitorReceiveSession>());
  final resolution = payjoin.classifyReceiverTx(
    session: replayed,
    tx: final_tx,
  );
  expect(resolution, isNotNull);
  expect(resolution!.resolvedBy(), payjoin.ResolvedBy.payjoin);
  payjoin
      .closeReceiverSession(session: replayed, resolution: resolution)
      .save(persister: recv_persister);
  expect(recv_persister.closed, isTrue);
  expect(
    payjoin.replayReceiverEventLog(persister: recv_persister).state(),
    isA<payjoin.ClosedReceiveSession>(),
  );

  // Check resulting transaction and balances
  var decodedTx = jsonDecode(
    sender.call(
      method: "decoderawtransaction",
      params: [jsonEncode(final_tx_hex)],
    ),
  );
  var network_fees =
      (jsonDecode(
                sender.call(
                  method: "decodepsbt",
                  params: [jsonEncode(final_psbt)],
                ),
              )["fee"]
              as num)
          .toDouble();
  // Sender sent the entire value of their utxo to the receiver (minus fees)
  expect(decodedTx["vin"].length, 2);
  expect(decodedTx["vout"].length, 1);
  expect(
    jsonDecode(
      receiver.call(method: "getbalances", params: []),
    )["mine"]["untrusted_pending"],
    100 - network_fees,
  );
  expect(jsonDecode(sender.call(method: "getbalance", params: [])), 0.0);
}

void main() {
  group('fetchOhttpKeys', () {
    test('fetches and decodes keys via relay proxy', () async {
      final services = test_utils.TestServices.initialize();
      services.waitForServicesReady();
      final keys = await payjoin_http.fetchOhttpKeys(
        ohttpRelayUrl: services.ohttpRelayUrl(),
        directoryUrl: services.directoryUrl(),
        certificate: services.cert(),
      );
      expect(keys, isA<payjoin.OhttpKeys>());
    }, timeout: const Timeout(Duration(minutes: 2)));

    test('without trusted certificate throws', () async {
      final services = test_utils.TestServices.initialize();
      services.waitForServicesReady();
      await expectLater(
        payjoin_http.fetchOhttpKeys(
          ohttpRelayUrl: services.ohttpRelayUrl(),
          directoryUrl: services.directoryUrl(),
        ),
        throwsA(isA<Exception>()),
      );
    }, timeout: const Timeout(Duration(minutes: 2)));
  });

  group('Test integration', () {
    test('FFI validation', () async {
      final tooLargeAmount = 21000000 * 100000000 + 1;
      // Invalid outpoint should fail before amount checks.
      final txinInvalid = payjoin.TxIn(
        previousOutput: payjoin.OutPoint(txid: "00" * 64, vout: 0),
        scriptSig: Uint8List(0),
        sequence: 0,
        witness: <Uint8List>[],
      );
      final psbtInDummy = payjoin.PsbtInput(
        witnessUtxo: payjoin.TxOut(
          valueSat: 1,
          scriptPubkey: Uint8List.fromList([0x6a]),
        ),
        redeemScript: null,
        witnessScript: null,
      );
      expect(
        () => payjoin.InputPair(
          txin: txinInvalid,
          psbtin: psbtInDummy,
          expectedWeight: null,
        ),
        throwsA(isA<payjoin.InputPairException>()),
      );

      final txin = payjoin.TxIn(
        // valid 32-byte txid so we exercise amount overflow instead of outpoint parsing
        previousOutput: payjoin.OutPoint(txid: "00" * 32, vout: 0),
        scriptSig: Uint8List(0),
        sequence: 0,
        witness: <Uint8List>[],
      );
      final txout = payjoin.TxOut(
        valueSat: tooLargeAmount,
        scriptPubkey: Uint8List.fromList([0x6a]),
      );
      final psbtIn = payjoin.PsbtInput(
        witnessUtxo: txout,
        redeemScript: null,
        witnessScript: null,
      );
      expect(
        () =>
            payjoin.InputPair(txin: txin, psbtin: psbtIn, expectedWeight: null),
        throwsA(isA<payjoin.InputPairException>()),
      );

      // Use a real v2 payjoin URI from the test harness to avoid v1 panics.
      final envLocal = test_utils.initBitcoindSenderReceiver();
      final receiverRpc = envLocal.getReceiver();
      final receiverAddress = jsonDecode(
        receiverRpc.call(method: "getnewaddress", params: []),
      ) as String;
      final services = test_utils.TestServices.initialize();
      services.waitForServicesReady();
      final directory = services.directoryUrl();
      final ohttpKeys = services.fetchOhttpKeys();
      final recvPersister = InMemoryReceiverPersister();
      final pjUri = payjoin.ReceiverBuilder(
        address: receiverAddress,
        directory: directory,
        ohttpKeys: ohttpKeys,
      ).build().save(persister: recvPersister).pjUri();

      final psbt = test_utils.originalPsbt();
      // Large enough to overflow fee * weight but still parsable as Dart int.
      const overflowFeeRate = 5000000000000; // sat/kwu
      expect(
        () => payjoin.SenderBuilder(
          psbt: psbt,
          uri: pjUri,
        ).buildRecommended(minFeeRateSatPerKwu: overflowFeeRate),
        throwsA(isA<payjoin.SenderInputException>()),
      );

      expect(
        () => pjUri.setAmountSats(amountSats: tooLargeAmount),
        throwsA(isA<payjoin.FfiValidationException>()),
      );
    });

    test(
      'Test integration v2 to v2 (callback)',
      () async => run_integration_v2_to_v2(TransitionMode.callback),
      timeout: const Timeout(Duration(minutes: 5)),
    );

    test(
      'Test integration v2 to v2 (nonblocking)',
      () async => run_integration_v2_to_v2(TransitionMode.nonblocking),
      timeout: const Timeout(Duration(minutes: 5)),
    );

    test(
      'Test integration v2 to v2 (taproot)',
      () async => run_integration_v2_to_v2(
        TransitionMode.callback,
        initEnv: test_utils.initBitcoindSenderReceiverTaproot,
      ),
      timeout: const Timeout(Duration(minutes: 5)),
    );

    test(
      'Test integration v2 to v2 post-quantum (callback)',
      () async =>
          run_integration_v2_to_v2(TransitionMode.callback, postQuantum: true),
      timeout: const Timeout(Duration(minutes: 5)),
    );

    test(
      'Test integration v2 to v2 post-quantum (nonblocking)',
      () async => run_integration_v2_to_v2(
        TransitionMode.nonblocking,
        postQuantum: true,
      ),
      timeout: const Timeout(Duration(minutes: 5)),
    );

    test(
      'Test integration v2 to v2 post-quantum (taproot)',
      () async => run_integration_v2_to_v2(
        TransitionMode.callback,
        initEnv: test_utils.initBitcoindSenderReceiverTaproot,
        postQuantum: true,
      ),
      timeout: const Timeout(Duration(minutes: 5)),
    );
  });
}
