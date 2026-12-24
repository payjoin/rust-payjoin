import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:test/test.dart';
import "package:payjoin/payjoin.dart" as payjoin;

import "utils.dart";

// A consensus-encoded transaction with one input and one output. It spends
// nothing a fresh session holds.
final unrelatedTx = Uint8List.fromList(
  hex.decode(
    "02000000010000000000000000000000000000000000000000000000000000000000000000"
    "0000000000ffffffff0100000000000000000000000000",
  ),
);

final ohttpKeys = Uint8List.fromList(
  hex.decode(
    "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003",
  ),
);

payjoin.ReceiverBuilder receiverBuilder() => payjoin.ReceiverBuilder(
  address: "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
  directory: "https://example.com",
  ohttpKeys: payjoin.OhttpKeys.decode(bytes: ohttpKeys),
);

void main() {
  group('Test URIs', () {
    test('Test url userinfo rejection', () {
      var uri =
          "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=1&pj=https://example@evil.com?ciao";
      expect(
        () => payjoin.Uri.parse(uri: uri),
        throwsA(
          isA<payjoin.UriParseException>().having(
            (e) => e.toString(),
            'display',
            contains('UserinfoNotSupported'),
          ),
        ),
      );
    });

    test('Test url encoded', () {
      var uri =
          "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=1&pj=https%3A%2F%2Fexample.com%3Fciao";
      final result = payjoin.Uri.parse(uri: uri);
      expect(result, isA<payjoin.Uri>(), reason: "pj url encoded is not valid");
    });

    test('Test valid url', () {
      var uri =
          "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=1&pj=https://example.com?ciao";
      final result = payjoin.Uri.parse(uri: uri);
      expect(result, isA<payjoin.Uri>(), reason: "pj is not a valid url");
    });

    test('Test plus in pj survives a round trip', () {
      // Older v2 URIs separate the fragment parameters with `+`, which a
      // form decoder would turn into a space.
      var uri =
          "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=1&pj=HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ%23EX1C4UC6ES+OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC+RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";
      final parsed = payjoin.Uri.parse(uri: uri);
      expect(parsed.asString(), uri);
      expect(parsed.checkPjSupported().asString(), uri);
    });

    test('Test missing amount', () {
      var uri =
          "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?pj=https://testnet.demo.btcpayserver.org/BTC/pj";
      final result = payjoin.Uri.parse(uri: uri);
      expect(result, isA<payjoin.Uri>(), reason: "missing amount should be ok");
    });

    test('Test valid uris', () {
      final https = payjoin.exampleUrl();
      final onion =
          "http://vjdpwgybvubne5hda6v4c5iaeeevhge6jvo3w2cl6eocbwwvwxp7b7qd.onion";

      final base58 = "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX";
      final bech32Upper = "BITCOIN:TB1Q6D3A2W975YNY0ASUVD9A67NER4NKS58FF0Q8G4";
      final bech32Lower = "bitcoin:tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4";

      final addresses = [base58, bech32Upper, bech32Lower];
      final pjs = [https, onion];

      for (final address in addresses) {
        for (final pj in pjs) {
          final uri = "$address?amount=1&pj=$pj";
          try {
            payjoin.Uri.parse(uri: uri);
          } catch (e) {
            fail("Failed to create a valid Uri for $uri. Error: $e");
          }
        }
      }
    });
  });

  group("Test Persistence", () {
    test("Test receiver persistence", () {
      var persister = InMemoryReceiverPersister();
      payjoin.ReceiverBuilder(
        address: "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
        directory: "https://example.com",
        ohttpKeys: payjoin.OhttpKeys.decode(
          bytes: Uint8List.fromList(
            hex.decode(
              "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003",
            ),
          ),
        ),
      ).build().save(persister: persister);
      final result = payjoin.replayReceiverEventLog(persister: persister);
      expect(
        result.state(),
        isA<payjoin.InitializedReceiveSession>(),
        reason: "receiver should be in Initialized state",
      );
    });

    test("Test classify receiver tx without fallback", () {
      // A session that has not received the original has nothing to compare
      // against, and bytes that are not a transaction are rejected whatever
      // the session's state.
      var persister = InMemoryReceiverPersister();
      payjoin.ReceiverBuilder(
        address: "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
        directory: "https://example.com",
        ohttpKeys: payjoin.OhttpKeys.decode(
          bytes: Uint8List.fromList(
            hex.decode(
              "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003",
            ),
          ),
        ),
      ).build().save(persister: persister);
      final state = payjoin
          .replayReceiverEventLog(persister: persister)
          .state();

      expect(
        payjoin.classifyReceiverTx(session: state, tx: unrelatedTx),
        isNull,
      );
      expect(
        () => payjoin.classifyReceiverTx(
          session: state,
          tx: Uint8List.fromList([0]),
        ),
        throwsA(isA<payjoin.TransactionParseException>()),
      );
    });

    test("Test sender persistence", () {
      var receiver_persister = InMemoryReceiverPersister();
      var receiver = payjoin.ReceiverBuilder(
        address: "2MuyMrZHkbHbfjudmKUy45dU4P17pjG2szK",
        directory: "https://example.com",
        ohttpKeys: payjoin.OhttpKeys.decode(
          bytes: Uint8List.fromList(
            hex.decode(
              "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003",
            ),
          ),
        ),
      ).build().save(persister: receiver_persister);
      var uri = receiver.pjUri();

      var sender_persister = InMemorySenderPersister();
      var psbt = payjoin.originalPsbt();
      payjoin.SenderBuilder(psbt: psbt, uri: uri)
          .buildRecommended(minFeeRateSatPerKwu: 1000)
          .save(persister: sender_persister);
      final senderResult = payjoin.replaySenderEventLog(
        persister: sender_persister,
      );
      expect(
        senderResult.state(),
        isA<payjoin.WithReplyKeySendSession>(),
        reason: "sender should be in WithReplyKey state",
      );
    });
  });

  group("Test Post-Quantum", () {
    test("Test retry carries the error", () {
      final pqBuilder = receiverBuilder().withPostQuantum();
      final request = pqBuilder.createKeyRequest(
        ohttpRelay: "https://example.com",
      );
      final step = pqBuilder.processKeyResponse(
        body: Uint8List(1),
        ctx: request.clientResponse,
      );
      expect(step, isA<payjoin.RetryPqKeyPostStep>());
      final retry = step as payjoin.RetryPqKeyPostStep;
      expect(retry.inner.isOhttpDecapsulationFailure(), isTrue);
      // The builder is still there to ask again.
      pqBuilder.createKeyRequest(ohttpRelay: "https://example.com");
    });
  });

  group("Test Receiver Cancel", () {
    test("Test receiver cancel from initialized", () {
      var persister = InMemoryReceiverPersister();
      var initialized = payjoin.ReceiverBuilder(
        address: "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
        directory: "https://example.com",
        ohttpKeys: payjoin.OhttpKeys.decode(
          bytes: Uint8List.fromList(
            hex.decode(
              "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003",
            ),
          ),
        ),
      ).build().save(persister: persister);
      var cancelTransition = initialized.cancel();
      var fallbackTx = cancelTransition.save(persister: persister);
      expect(fallbackTx, isNull);
      final result = payjoin.replayReceiverEventLog(persister: persister);
      expect(
        result.state(),
        isA<payjoin.ClosedReceiveSession>(),
        reason: "receiver should be in Closed state after cancel",
      );
    });

    test("Test receiver cancel async from initialized", () async {
      var persister = InMemoryReceiverPersisterAsync();
      var initialized = await payjoin.ReceiverBuilder(
        address: "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
        directory: "https://example.com",
        ohttpKeys: payjoin.OhttpKeys.decode(
          bytes: Uint8List.fromList(
            hex.decode(
              "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003",
            ),
          ),
        ),
      ).build().saveAsync(persister: persister);
      var cancelTransition = initialized.cancel();
      var fallbackTx = await cancelTransition.saveAsync(persister: persister);
      expect(fallbackTx, isNull);
      final result = await payjoin.replayReceiverEventLogAsync(
        persister: persister,
      );
      expect(
        result.state(),
        isA<payjoin.ClosedReceiveSession>(),
        reason: "receiver should be in Closed state after cancel",
      );
    });
  });

  group("Test Sender Cancel", () {
    test("Test sender cancel from with reply key", () {
      var receiver_persister = InMemoryReceiverPersister();
      var receiver = payjoin.ReceiverBuilder(
        address: "2MuyMrZHkbHbfjudmKUy45dU4P17pjG2szK",
        directory: "https://example.com",
        ohttpKeys: payjoin.OhttpKeys.decode(
          bytes: Uint8List.fromList(
            hex.decode(
              "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003",
            ),
          ),
        ),
      ).build().save(persister: receiver_persister);
      var uri = receiver.pjUri();

      var sender_persister = InMemorySenderPersister();
      var psbt = payjoin.originalPsbt();
      var withReplyKey = payjoin.SenderBuilder(psbt: psbt, uri: uri)
          .buildRecommended(minFeeRateSatPerKwu: 1000)
          .save(persister: sender_persister);
      var cancelTransition = withReplyKey.cancel();
      var pendingFallback = cancelTransition.save(persister: sender_persister);
      expect(pendingFallback, isNotNull);
      expect(pendingFallback!.fallbackTx().length, greaterThan(0));
      final cancelledResult = payjoin.replaySenderEventLog(
        persister: sender_persister,
      );
      expect(
        cancelledResult.state(),
        isA<payjoin.SenderPendingFallbackSendSession>(),
        reason: "sender should be in SenderPendingFallback state after cancel",
      );
      pendingFallback.close().save(persister: sender_persister);
      final closedResult = payjoin.replaySenderEventLog(
        persister: sender_persister,
      );
      expect(
        closedResult.state(),
        isA<payjoin.ClosedSendSession>(),
        reason: "sender should be in Closed state after close",
      );
    });

    test("Test sender cancel async from with reply key", () async {
      var receiver_persister = InMemoryReceiverPersisterAsync();
      var receiver = await payjoin.ReceiverBuilder(
        address: "2MuyMrZHkbHbfjudmKUy45dU4P17pjG2szK",
        directory: "https://example.com",
        ohttpKeys: payjoin.OhttpKeys.decode(
          bytes: Uint8List.fromList(
            hex.decode(
              "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003",
            ),
          ),
        ),
      ).build().saveAsync(persister: receiver_persister);
      var uri = receiver.pjUri();

      var sender_persister = InMemorySenderPersisterAsync();
      var psbt = payjoin.originalPsbt();
      var withReplyKey = await payjoin.SenderBuilder(psbt: psbt, uri: uri)
          .buildRecommended(minFeeRateSatPerKwu: 1000)
          .saveAsync(persister: sender_persister);
      var cancelTransition = withReplyKey.cancel();
      var pendingFallback = await cancelTransition.saveAsync(
        persister: sender_persister,
      );
      expect(pendingFallback, isNotNull);
      expect(pendingFallback!.fallbackTx().length, greaterThan(0));
      final cancelledResult = await payjoin.replaySenderEventLogAsync(
        persister: sender_persister,
      );
      expect(
        cancelledResult.state(),
        isA<payjoin.SenderPendingFallbackSendSession>(),
        reason: "sender should be in SenderPendingFallback state after cancel",
      );
      await pendingFallback.close().saveAsync(persister: sender_persister);
      final closedResult = await payjoin.replaySenderEventLogAsync(
        persister: sender_persister,
      );
      expect(
        closedResult.state(),
        isA<payjoin.ClosedSendSession>(),
        reason: "sender should be in Closed state after close",
      );
    });
  });

  group("Test Async Persistence", () {
    test("Test receiver async persistence", () async {
      var persister = InMemoryReceiverPersisterAsync();
      await payjoin.ReceiverBuilder(
        address: "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
        directory: "https://example.com",
        ohttpKeys: payjoin.OhttpKeys.decode(
          bytes: Uint8List.fromList(
            hex.decode(
              "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003",
            ),
          ),
        ),
      ).build().saveAsync(persister: persister);
      final result = await payjoin.replayReceiverEventLogAsync(
        persister: persister,
      );
      expect(
        result.state(),
        isA<payjoin.InitializedReceiveSession>(),
        reason: "receiver should be in Initialized state",
      );
    });

    test("Test sender async persistence", () async {
      var receiver_persister = InMemoryReceiverPersisterAsync();
      var receiver = await payjoin.ReceiverBuilder(
        address: "2MuyMrZHkbHbfjudmKUy45dU4P17pjG2szK",
        directory: "https://example.com",
        ohttpKeys: payjoin.OhttpKeys.decode(
          bytes: Uint8List.fromList(
            hex.decode(
              "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003",
            ),
          ),
        ),
      ).build().saveAsync(persister: receiver_persister);
      var uri = receiver.pjUri();

      var sender_persister = InMemorySenderPersisterAsync();
      var psbt = payjoin.originalPsbt();
      await payjoin.SenderBuilder(psbt: psbt, uri: uri)
          .buildRecommended(minFeeRateSatPerKwu: 1000)
          .saveAsync(persister: sender_persister);
      final senderResult = await payjoin.replaySenderEventLogAsync(
        persister: sender_persister,
      );
      expect(
        senderResult.state(),
        isA<payjoin.WithReplyKeySendSession>(),
        reason: "sender should be in WithReplyKey state",
      );
    });

    test("Validation sender builder rejects bad psbt", () {
      final uri = payjoin.Uri.parse(
        uri: "bitcoin:tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4?pj=https://example.com/pj",
      ).checkPjSupported();
      expect(
        () => payjoin.SenderBuilder(psbt: "not-a-psbt", uri: uri),
        throwsA(isA<payjoin.SenderInputException>()),
      );
    });
  });
}
