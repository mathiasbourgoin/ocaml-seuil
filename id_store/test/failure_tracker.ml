module Tracker = Seuil_id_store.Failure_tracker

let sweep_and_saturate () =
  let t = Tracker.create () in
  for index = 1 to 127 do
    Tracker.record t ~credential_id:(string_of_int index) ~now_ns:0L
  done;
  Alcotest.(check int) "known entries before sweep" 127 (Tracker.size t);
  Tracker.record t ~credential_id:"current" ~now_ns:60_000_000_000L;
  Alcotest.(check int) "expired entries swept" 1 (Tracker.size t);
  for _ = 1 to 10 do
    Tracker.record t ~credential_id:"current" ~now_ns:60_000_000_000L
  done;
  Alcotest.(check int) "count saturates" 5
    (Tracker.count t ~credential_id:"current" ~now_ns:60_000_000_000L);
  Tracker.clear t ~credential_id:"current";
  Alcotest.(check int) "success clears entry" 0 (Tracker.size t)

let () = Alcotest.run "failed assertion memory" [
  "tracker", [Alcotest.test_case "sweep and saturation" `Quick sweep_and_saturate]
]
