module W = Checkpoint_wire
module Request = Cohttp.Request.Private.Make (Cohttp_eio.Private.IO)
module Response = Cohttp.Response.Private.Make (Cohttp_eio.Private.IO)
type error = Refused | Unavailable | Unknown
type frame_error = error
type delivery = Runtime_delivery of Runner_lane_ledger.delivery_witness |
  Cold_delivery of Runner_lane_ledger.ColdRetirement.delivery
type t = { identity : unit ref; owner : Domain.id;
  exchange : deadline:Mtime.t -> W.request -> (W.snapshot, error) result }
type observation = { context : unit ref; value : W.snapshot }
let equal_digest a b = String.length a = 32 && String.length b = 32 &&
  Digestif.SHA256.equal (Digestif.SHA256.of_raw_string a) (Digestif.SHA256.of_raw_string b)
let within mono_clock deadline operation =
  if Mtime.compare (Eio.Time.Mono.now mono_clock) deadline >= 0 then raise Eio.Time.Timeout;
  Eio.Fiber.first operation (fun () ->
    Eio.Time.Mono.sleep_until mono_clock deadline; raise Eio.Time.Timeout)
let exchange_frame ?delivery net mono_clock socket channel ~deadline ~advance ~path ~body =
  let (let*)=Result.bind in
  let possible=ref false in
  let delivery_gate ()=match delivery with
    |None->Ok()
    |Some witness->
      let now=Eio.Time.Mono.now mono_clock in
      (match (match witness with
        |Runtime_delivery witness->Runner_lane_ledger.delivery_check witness ~now ~deadline
        |Cold_delivery witness->Runner_lane_ledger.ColdRetirement.delivery_check witness ~now ~deadline) with
      |Ok()->Ok()|Error _->Error(if !possible then Unknown else Refused)) in
  let failed = if advance then Unknown else Unavailable in
  try let outcome=within mono_clock deadline (fun () -> Eio.Switch.run (fun sw ->
    let* ()=delivery_gate() in
    match Private_socket.connect_checkpoint ~sw net ~path:socket channel with
    | Error () -> Error failed
    | Ok connection ->
      let* ()=delivery_gate() in
      let* ()=Eio.Buf_write.with_flow connection (fun output ->
        let headers = Http.Header.of_list ["Host", "seuil-checkpoint";
          "Content-Type", "application/json"; "Content-Length", string_of_int (String.length body);
          "Connection", "close"] in
        let request = Cohttp.Request.make ~version:`HTTP_1_1 ~headers ~meth:`POST (Uri.of_string path) in
        let request = {request with headers} in
        let* ()=delivery_gate() in
        possible:=true;
        Request.write ~flush:false (fun writer -> Request.write_body writer body) request output;
        Eio.Buf_write.flush output;
        Ok()) in
      let input = Eio.Buf_read.of_flow ~max_size:4096 connection in
      match Response.read input with
      | `Eof | `Invalid _ -> Error failed
      | `Ok response ->
        let status = Http.Status.to_int (Http.Response.status response) in
        match W.response_length ~version:(Http.Response.version response)
          ~headers:(Http.Header.to_list (Http.Response.headers response)) with
        | None -> Error failed
        | Some n ->
          let body = Eio.Buf_read.take n input in
          (* Reuse this reader: read-ahead must not hide a second reply. *)
          let eof = Eio.Buf_read.peek_char input = None in
          if not eof || Mtime.compare(Eio.Time.Mono.now mono_clock)deadline>=0 then Error failed else
          if status = 403 then Error Refused
          else if status <> 200 && status<>429 then Error failed else Ok(status,body))) in
    let* ()=delivery_gate() in
    match outcome with Ok _ when Mtime.compare(Eio.Time.Mono.now mono_clock)deadline>=0->Error failed
    |result->result
  with Eio.Time.Timeout | Eio.Io _ | End_of_file | Eio.Buf_read.Buffer_limit_exceeded ->
    (match delivery_gate() with Error error->Error error|Ok()->Error failed)
let exchange net mono_clock socket channel identity ~deadline request =
  let advance=match request with W.Read->false|W.Advance _->true in
  let path=match request with W.Read->"/checkpoint/read"|W.Advance _->"/checkpoint/advance" in
  match exchange_frame net mono_clock socket channel ~deadline ~advance ~path ~body:(W.request_body request) with
  |Error error->Error error
  |Ok(429,_)->Error(if advance then Unknown else Unavailable)
  |Ok(_,body)->match W.response body with
    |None->Error(if advance then Unknown else Unavailable)
    |Some response when response.identity<>identity->Error(if advance then Unknown else Refused)
    |Some response->let actual=response.snapshot in
      match request with W.Read->Ok actual |W.Advance(expected,digest)->
        if actual.floor=Int64.succ expected.floor && equal_digest actual.digest digest
        then Ok actual else Error Unknown
let configure net ~mono_clock ~deadline ~socket ~checkpoint_uid ~service_uid ~channel_gid
    ~issuer ~audience ~runner_id =
  let identity=W.{issuer;audience;runner_id} in
  if not (W.valid_identity identity) then Error Refused else
  match Private_socket.checkpoint_channel ~checkpoint_uid ~service_uid ~channel_gid with
  | Error () -> Error Refused
  | Ok channel ->
    let exchange = exchange net mono_clock socket channel identity in
    match exchange ~deadline W.Read with
    | Error error -> Error error
    | Ok _ -> Ok {identity = ref (); owner = Domain.self (); exchange}
let read t ~deadline =
  if Domain.self () <> t.owner then Error Refused else
  Result.map (fun value -> {context = t.identity; value}) (t.exchange ~deadline W.Read)
let advance t ~deadline ~expected ~digest =
  if Domain.self () <> t.owner || expected.context != t.identity ||
     expected.value.floor = Int64.max_int || String.length digest <> 32 then Error Refused
  else Result.map (fun value -> {context = t.identity; value})
    (t.exchange ~deadline (W.Advance (expected.value, digest)))
let facts observation = observation.value.floor, observation.value.digest

module Lanes = struct
  module V=W.Lanes
  module Ledger=Runner_lane_ledger
  type error=Refused|Unavailable|Unknown|Busy
  let frame_error (error:frame_error)=match error with
    |Refused->Refused|Unavailable->Unavailable|Unknown->Unknown
  type delivery=Ledger.delivery_witness * W.RuntimeRetirement.proof
  type t={identity:unit ref;domain:Domain.id;configured:W.identity;
          now:unit->Mtime.t;runtime:W.Retirement.response option;
          retirement_conversion:string option;
          exchange:delivery:delivery option->deadline:Mtime.t->V.request->(V.response,error)result}
  type owner={context:unit ref;value:V.owner}
  type lane={context:unit ref;owner:V.owner;value:V.lane}
  let owned t=Domain.self()=t.domain
  let delivery t witness ~deadline =
    match witness,t.runtime with
    |None,None->Ok None
    |None,Some _->Error Refused
    |Some witness,runtime->
      let now=if owned t then t.now() else deadline in
      (match Ledger.consume_delivery witness ~now ~deadline with
      |Error _->Error Refused
      |Ok(identity,owner,prepared,frontier,activation_lease)->match runtime with
        |None->Error Refused
        |Some ready when Option.fold ~none:false
          ~some:(fun conversion->Ledger.delivery_matches_conversion witness ~conversion)
          t.retirement_conversion && equal_digest identity(V.owner_key t.configured) &&
          frontier.sequence=ready.frontier.sequence &&
          equal_digest frontier.frontier_digest ready.frontier.digest->
          Ok(Some(witness,W.RuntimeRetirement.{identity;
            owner=V.{generation=owner.generation;digest=owner.digest;max_lanes=owner.max_lanes};
            prepared;frontier=ready.frontier;challenge=ready.challenge;activation_lease}))
        |Some _->Error Refused)
  let configure_with ~conversion net ~mono_clock ~deadline ~socket ~checkpoint_uid ~service_uid ~channel_gid
      ~issuer ~audience ~runner_id =
    let configured=W.{issuer;audience;runner_id} in
    if not(W.valid_identity configured) ||
      (match conversion with Some value->String.length value<>32|None->false)
    then Error Refused else
    match Private_socket.checkpoint_channel ~checkpoint_uid ~service_uid ~channel_gid with
    |Error()->Error Refused
    |Ok channel->
      let exchange ~delivery ~deadline request=
        match delivery with Some _->Error Refused|None->
        let advance=match request with V.Advance_owner _|V.Advance_lane _->true|_->false in
        let path,body=match conversion with
          |None->V.request_path request,V.request_body request
          |Some conversion->W.Custodied.request_path request,
            W.Custodied.request_body ~conversion request in
        match exchange_frame net mono_clock socket channel ~deadline ~advance
          ~path ~body with
        |Error error->Error(frame_error error)
        |Ok(429,"{\"error\":\"Busy\"}")->Error Busy
        |Ok(429,_)->Error(if advance then Unknown else Unavailable)
        |Ok(_,body)->match (match conversion with None->V.response body
            |Some conversion->W.Custodied.response ~conversion body) with
          |Some response->Ok response|None->Error(if advance then Unknown else Unavailable) in
      match exchange ~delivery:None ~deadline V.Read_owner with
      |Ok(V.Owner(key,_)) when equal_digest key (V.owner_key configured)->
        Ok {identity=ref();domain=Domain.self();configured;exchange;
            now=(fun()->Eio.Time.Mono.now mono_clock);runtime=None;retirement_conversion=None}
      |Ok _->Error Refused|Error error->Error error
  let configure net ~mono_clock ~deadline ~socket ~checkpoint_uid ~service_uid ~channel_gid
      ~issuer ~audience ~runner_id =
    configure_with ~conversion:None net ~mono_clock ~deadline ~socket ~checkpoint_uid
      ~service_uid ~channel_gid ~issuer ~audience ~runner_id
  let configure_custodied net ~mono_clock ~deadline ~socket ~checkpoint_uid ~service_uid ~channel_gid
      ~issuer ~audience ~runner_id ~conversion =
    configure_with ~conversion:(Some conversion) net ~mono_clock ~deadline ~socket
      ~checkpoint_uid ~service_uid ~channel_gid ~issuer ~audience ~runner_id
  let configure_retirement net ~mono_clock ~deadline ~socket ~checkpoint_uid ~service_uid ~channel_gid
      ~issuer ~audience ~runner_id ~conversion =
    let (let*)=Result.bind in
    let configured=W.{issuer;audience;runner_id} in
    if not(W.valid_identity configured)||String.length conversion<>32 then Error Refused else
    let* channel=Result.map_error(fun()->Refused)
      (Private_socket.checkpoint_channel ~checkpoint_uid ~service_uid ~channel_gid) in
    let* status,body=Result.map_error frame_error(exchange_frame net mono_clock socket channel
      ~deadline ~advance:false ~path:"/checkpoint/v4/ready"
      ~body:(W.RuntimeRetirement.readiness_body ~conversion)) in
    let* ready=match status,W.Retirement.response ~conversion body with
      |200,Some ready when ready.paired && equal_digest ready.owner_key(V.owner_key configured) &&
        ready.target.key=String.make 32 '\000' && not ready.target.retained &&
        ready.target.floor=0L && ready.target.digest=String.make 32 '\000'->Ok ready
      |_->Error Refused in
    let exchange ~delivery ~deadline request=match delivery with
      |None->Error Refused
      |Some(witness,(proof:W.RuntimeRetirement.proof))->
        let phase=match request,proof.prepared with
          |V.Advance_owner(expected,digest),true->expected.generation<Int64.max_int &&
            proof.owner.generation=Int64.succ expected.generation &&
            proof.owner.max_lanes=expected.max_lanes && equal_digest proof.owner.digest digest
          |(V.Read_owner|V.Read_lane _|V.Advance_lane _),false->true
          |_->false in
        if not phase then Error Refused else
        let advance=match request with V.Advance_owner _|V.Advance_lane _->true|_->false in
        match exchange_frame ~delivery:(Runtime_delivery witness) net mono_clock socket channel ~deadline ~advance
          ~path:(W.RuntimeRetirement.request_path request)
          ~body:(W.RuntimeRetirement.request_body ~conversion proof request) with
        |Error error->Error(frame_error error)
        |Ok(429,"{\"error\":\"Busy\"}")->Error Busy
        |Ok(429,_)->Error(if advance then Unknown else Unavailable)
        |Ok(_,body)->match W.RuntimeRetirement.response ~conversion body with
          |Some(actual,response) when actual=proof->Ok response
          |_->Error(if advance then Unknown else Unavailable) in
    Ok{identity=ref();domain=Domain.self();configured;exchange;
      now=(fun()->Eio.Time.Mono.now mono_clock);runtime=Some ready;retirement_conversion=Some conversion}
  let retirement_frontier t=Option.map(fun ready->ready.W.Retirement.frontier)t.runtime
  let read_owner ?witness t ~deadline =
    let (let*)=Result.bind in
    let* delivery=delivery t witness ~deadline in
    if not(owned t) then Error Refused else
    match t.exchange ~delivery ~deadline V.Read_owner with
    |Ok(V.Owner(key,value)) when equal_digest key (V.owner_key t.configured)->Ok {context=t.identity;value}
    |Ok _->Error Refused|Error error->Error error
  let advance_owner ?witness t ~deadline ~(expected:owner) ~digest =
    let (let*)=Result.bind in
    let* delivery=delivery t witness ~deadline in
    if not(owned t) || expected.context!=t.identity || expected.value.generation=Int64.max_int ||
      String.length digest<>32 then Error Refused else
    match t.exchange ~delivery ~deadline(V.Advance_owner(expected.value,digest)) with
    |Ok(V.Owner(key,value)) when equal_digest key (V.owner_key t.configured) &&
      value.generation=Int64.succ expected.value.generation && value.max_lanes=expected.value.max_lanes &&
      equal_digest value.digest digest->Ok {context=t.identity;value}
    |Ok _->Error Unknown|Error error->Error error
  let read_lane ?witness t ~deadline ~(owner:owner) ~key =
    let (let*)=Result.bind in
    let* delivery=delivery t witness ~deadline in
    if not(owned t) || owner.context!=t.identity || String.length key<>32 then Error Refused else
    match t.exchange ~delivery ~deadline(V.Read_lane(V.owner_proof t.configured owner.value,key)) with
    |Ok(V.Lane value) when equal_digest key value.key && value.generation=owner.value.generation->
      Ok {context=t.identity;owner=owner.value;value}
    |Ok _->Error Refused|Error error->Error error
  let advance_lane ?witness t ~deadline ~(expected:lane) ~digest =
    let (let*)=Result.bind in
    let* delivery=delivery t witness ~deadline in
    if not(owned t) || expected.context!=t.identity || expected.value.floor=Int64.max_int ||
      String.length digest<>32 then Error Refused else
    let predecessor=W.{floor=expected.value.floor;digest=expected.value.digest} in
    match t.exchange ~delivery ~deadline(V.Advance_lane(V.owner_proof t.configured expected.owner,
      predecessor,expected.value.key,digest)) with
    |Ok(V.Lane value) when value.generation=expected.owner.generation &&
      equal_digest value.key expected.value.key && value.floor=Int64.succ expected.value.floor &&
      equal_digest value.digest digest->Ok {expected with value}
    |Ok _->Error Unknown|Error error->Error error
  let owner_facts (owner:owner)=owner.value
  let lane_facts (lane:lane)=lane.value
end

module ColdRetirement = struct
  module V=W.Retirement
  module Ledger=Runner_lane_ledger
  type error=Refused|Unavailable|Unknown
  type t={identity:unit ref;domain:Domain.id;configured:W.identity;conversion:string;
    now:unit->Mtime.t;
    history:deadline:Mtime.t -> key:string -> (V.commit,error)result;
    exchange:delivery:Ledger.ColdRetirement.delivery option->deadline:Mtime.t -> V.request -> (V.response,error)result}
  type observation={context:unit ref;value:V.response}
  type proposal={context:unit ref;request:V.commit}
  let configure net ~mono_clock ~deadline ~socket ~checkpoint_uid ~service_uid
      ~channel_gid ~issuer ~audience ~runner_id ~conversion =
    let configured=W.{issuer;audience;runner_id} in
    if not(W.valid_identity configured) || String.length conversion<>32 then Error Refused else
    match Private_socket.checkpoint_channel ~checkpoint_uid ~service_uid ~channel_gid with
    |Error()->Error Refused
    |Ok channel->
      let send ~delivery ~deadline request=
        let advance=match request with V.Inspect _|V.History _->false|_->true in
        let delivery=Option.map(fun witness->Cold_delivery witness)delivery in
        match exchange_frame ?delivery net mono_clock socket channel ~deadline ~advance
          ~path:(V.path request) ~body:(V.request_body ~conversion request) with
        |Error Refused->Error Refused|Error Unavailable->Error Unavailable|Error Unknown->Error Unknown
        |Ok(status,body) when status=200->Ok body
        |Ok _->Error(if advance then Unknown else Unavailable) in
      let exchange ~delivery ~deadline request=
        match send ~delivery ~deadline request with
        |Error error->Error error
        |Ok body->match V.response ~conversion body with
          |Some value when equal_digest value.owner_key(W.Lanes.owner_key configured)->Ok value
          |_->Error(match request with V.Inspect _|V.History _->Unavailable|_->Unknown) in
      let history ~deadline ~key=match send ~delivery:None ~deadline(V.History key) with
        |Error error->Error error
        |Ok body->match V.request ~conversion ~path:"/checkpoint/v4/cold/retirement/commit" body with
          |Some(V.Commit commit) when equal_digest commit.target.key key && commit.local.key=key->Ok commit
          |_->Error Unavailable in
      match exchange ~delivery:None ~deadline(V.Inspect(String.make 32 '\000')) with
      |Error error->Error error
      |Ok _->Ok{identity=ref();domain=Domain.self();configured;conversion;exchange;history;
          now=(fun()->Eio.Time.Mono.now mono_clock)}
  let inspect t ~deadline ~key =
    if Domain.self()<>t.domain || String.length key<>32 then Error Refused else
    match t.exchange ~delivery:None ~deadline(V.Inspect key) with
    |Ok value when equal_digest value.target.key key->Ok{context=t.identity;value}
    |Ok _->Error Unavailable|Error error->Error error
  let facts (observation:observation)=observation.value
  let local_operation t (proposal:proposal) ~key =
    if Domain.self()<>t.domain || proposal.context!=t.identity ||
      not(equal_digest(Ledger.key_digest key)proposal.request.target.key) then Error Refused else
    let commit=proposal.request in
    let owner=Ledger.{issuer=t.configured.issuer;audience=t.configured.audience;
      runner=t.configured.runner_id;generation=commit.owner.generation;
      digest=commit.owner.digest;max_lanes=commit.owner.max_lanes} in
    let predecessor (target:V.target)=Ledger.{retained=target.retained;floor=target.floor;digest=target.digest} in
    match Ledger.retirement_commitment key ~owner
      ~frontier:Ledger.{sequence=commit.frontier.sequence;frontier_digest=commit.frontier.digest}
      ~local:(predecessor commit.local) ~checkpoint:(predecessor commit.target) ~nonce:commit.nonce with
    |Error _->Error Refused
    |Ok operation->let actual,next=Ledger.retirement_facts operation in
      if equal_digest actual commit.operation && equal_digest next.frontier_digest commit.next_digest
      then Ok operation else Error Refused
  let recover t ~deadline ~key =
    let (let*)=Result.bind in
    if Domain.self()<>t.domain then Error Refused else
    let* request=t.history ~deadline ~key:(Ledger.key_digest key) in
    let proposal={context=t.identity;request} in
    let* _=local_operation t proposal ~key in
    let* current=inspect t ~deadline ~key:(Ledger.key_digest key) in
    if not(equal_digest current.value.challenge request.challenge) then Error Refused
    else Ok proposal
  let same_lease (left:observation) (right:observation)=left.context==right.context &&
    equal_digest left.value.challenge right.value.challenge
  let propose t ~deadline ~(expected:observation) ~key ~(owner:Ledger.owner)
      ~(local:Ledger.retirement_predecessor) ~nonce =
    if Domain.self()<>t.domain || expected.context!=t.identity ||
      not expected.value.paired || not(equal_digest(Ledger.key_digest key)expected.value.target.key) ||
      owner.issuer<>t.configured.issuer || owner.audience<>t.configured.audience ||
      owner.runner<>t.configured.runner_id then Error Refused else
    let wire_owner=W.Lanes.{generation=owner.generation;digest=owner.digest;max_lanes=owner.max_lanes} in
    if wire_owner<>expected.value.owner then Error Refused else
    let target=expected.value.target in
    let checkpoint=Ledger.{retained=target.retained;floor=target.floor;digest=target.digest} in
    let frontier=Ledger.{sequence=expected.value.frontier.sequence;
      frontier_digest=expected.value.frontier.digest} in
    match Ledger.retirement_commitment key ~owner ~frontier ~local ~checkpoint ~nonce with
    |Error _->Error Refused
    |Ok operation->
      let operation,next=Ledger.retirement_facts operation in
      let local=V.{key=target.key;retained=local.retained;floor=local.floor;digest=local.digest} in
      let request=V.{challenge=expected.value.challenge;owner=wire_owner;
        frontier=expected.value.frontier;target;local;nonce;operation;next_digest=next.frontier_digest} in
      (* Fresh inspection is required before possible effect, not a retained
         observation or matching deadline alone. *)
      match inspect t ~deadline ~key:target.key with
      |Ok fresh when same_lease expected fresh && fresh.value=expected.value->
        Ok{context=t.identity;request}
      |Ok _->Error Refused|Error error->Error error
  let commit_with_delivery t ~delivery ~deadline (proposal:proposal) =
    if Domain.self()<>t.domain || proposal.context!=t.identity then Error Refused else
    match t.exchange ~delivery ~deadline(V.Commit proposal.request) with
    |Ok value when value.owner=proposal.request.owner &&
      value.target.key=proposal.request.target.key &&
      value.frontier.sequence=Int64.succ proposal.request.frontier.sequence &&
      equal_digest value.frontier.digest proposal.request.next_digest &&
      equal_digest value.challenge proposal.request.challenge->Ok{context=t.identity;value}
    |Ok _->Error Unknown|Error error->Error error
  let commit t ~deadline proposal =
    commit_with_delivery t ~delivery:None ~deadline proposal
  let commit_delivered_with_phase ~reconcile t ~deadline (proposal:proposal) ~delivery =
    let (let*)=Result.bind in
    let* identity,owner,frontier,paired,_=Result.map_error(fun _->Refused)
      (Ledger.ColdRetirement.consume_delivery delivery
        ~now:(if Domain.self()=t.domain then t.now() else deadline) ~deadline) in
    let wire_owner=W.Lanes.{generation=owner.generation;digest=owner.digest;max_lanes=owner.max_lanes} in
    let predecessor=frontier.sequence=proposal.request.frontier.sequence &&
      equal_digest frontier.frontier_digest proposal.request.frontier.digest in
    let successor=frontier.sequence=Int64.succ proposal.request.frontier.sequence &&
      equal_digest frontier.frontier_digest proposal.request.next_digest in
    if Domain.self()<>t.domain || proposal.context!=t.identity ||
      not((paired && predecessor) || (reconcile && not paired && successor)) ||
      not(Ledger.ColdRetirement.delivery_matches_conversion delivery ~conversion:t.conversion) ||
      not(equal_digest identity(W.Lanes.owner_key t.configured)) ||
      wire_owner<>proposal.request.owner
    then Error Refused else commit_with_delivery t ~delivery:(Some delivery) ~deadline proposal
  let commit_delivered t ~deadline proposal ~delivery =
    commit_delivered_with_phase ~reconcile:false t ~deadline proposal ~delivery
  let commit_reconciled_delivered t ~deadline proposal ~delivery =
    commit_delivered_with_phase ~reconcile:true t ~deadline proposal ~delivery
  let recover_local t ~deadline ~key operation =
    let (let*)=Result.bind in
    let owner,frontier,local,_,nonce=Ledger.retirement_original operation in
    let* before=inspect t ~deadline ~key:(Ledger.key_digest key) in
    if before.value.frontier.sequence<>frontier.sequence ||
      not(equal_digest before.value.frontier.digest frontier.frontier_digest) then Error Refused else
    let* proposal=propose t ~deadline ~expected:before ~key ~owner ~local ~nonce in
    let* reconstructed=local_operation t proposal ~key in
    if Ledger.retirement_facts reconstructed=Ledger.retirement_facts operation then Ok proposal
    else Error Refused
  let pair_initial_delivered t ~deadline ~(expected:observation) ~delivery =
    let (let*)=Result.bind in
    let* identity,owner,frontier,_,activation_lease=Result.map_error(fun _->Refused)
      (Ledger.ColdRetirement.consume_delivery delivery
        ~now:(if Domain.self()=t.domain then t.now() else deadline) ~deadline) in
    if not(Ledger.ColdRetirement.delivery_matches_conversion delivery ~conversion:t.conversion)
    then Error Refused else
    let zero=String.make 32 '\000' in
    let wire_owner=W.Lanes.{generation=owner.generation;digest=owner.digest;max_lanes=owner.max_lanes} in
    if Domain.self()<>t.domain || expected.context!=t.identity ||
      not(equal_digest identity(W.Lanes.owner_key t.configured)) ||
      wire_owner<>expected.value.owner || frontier.sequence<>0L ||
      frontier.frontier_digest<>zero || expected.value.frontier<>V.{sequence=0L;digest=zero} ||
      expected.value.target.key<>zero then Error Refused else
    let request=V.{pair_challenge=expected.value.challenge;
      pair_operation=initial_pair_commitment ~identity:t.configured ~conversion:t.conversion wire_owner;
      pair_frontier=expected.value.frontier;pair_key=zero;pair_identity=identity;
      pair_owner=wire_owner;pair_activation_lease=activation_lease} in
    match t.exchange ~delivery:(Some delivery) ~deadline(V.Pair request) with
    |Ok value when value.paired && value.owner=wire_owner && value.target.key=zero &&
      value.frontier=expected.value.frontier && equal_digest value.challenge expected.value.challenge->
      Ok{context=t.identity;value}
    |Ok _->Error Unknown|Error error->Error error

  let pair_initial t ~deadline ~expected ~witness =
    let (let*)=Result.bind in
    let* delivery=Result.map_error(fun _->Refused)
      (Ledger.ColdRetirement.delivery witness ~recipient:(Domain.self()) ~deadline) in
    pair_initial_delivered t ~deadline ~expected ~delivery

  let pair_delivered t ~deadline (proposal:proposal) ~(expected:observation) ~delivery =
    let (let*)=Result.bind in
    let* identity,owner,frontier,_,activation_lease=Result.map_error(fun _->Refused)
      (Ledger.ColdRetirement.consume_delivery delivery
        ~now:(if Domain.self()=t.domain then t.now() else deadline) ~deadline) in
    if not(Ledger.ColdRetirement.delivery_matches_conversion delivery ~conversion:t.conversion)
    then Error Refused else
    if Domain.self()<>t.domain || proposal.context!=t.identity || expected.context!=t.identity ||
      not(equal_digest expected.value.challenge proposal.request.challenge) then Error Refused else
    let wire_owner=W.Lanes.{generation=owner.generation;digest=owner.digest;max_lanes=owner.max_lanes} in
    if not(equal_digest identity(W.Lanes.owner_key t.configured)) ||
      wire_owner<>expected.value.owner || frontier.sequence<>expected.value.frontier.sequence ||
      not(equal_digest frontier.frontier_digest expected.value.frontier.digest) then Error Refused else
    let pair=V.{pair_challenge=expected.value.challenge;pair_operation=proposal.request.operation;
      pair_frontier=expected.value.frontier;pair_key=proposal.request.target.key;
      pair_identity=identity;pair_owner=wire_owner;pair_activation_lease=activation_lease} in
    match t.exchange ~delivery:(Some delivery) ~deadline(V.Pair pair) with
    |Ok value when value.paired && value.owner=expected.value.owner &&
      value.target.key=proposal.request.target.key &&
      value.frontier=expected.value.frontier && equal_digest value.challenge expected.value.challenge->
      Ok{context=t.identity;value}
    |Ok _->Error Unknown|Error error->Error error
  let pair t ~deadline proposal ~expected ~witness =
    let (let*)=Result.bind in
    let* delivery=Result.map_error(fun _->Refused)
      (Ledger.ColdRetirement.delivery witness ~recipient:(Domain.self()) ~deadline) in
    pair_delivered t ~deadline proposal ~expected ~delivery
end

module Cold = struct
  module V = W.Cold
  type error = Refused | Unavailable | Unknown
  type t = { identity:unit ref; domain:Domain.id; configured:W.identity;
    exchange:deadline:Mtime.t -> V.request -> (V.response,error) result }
  type observation = { context:unit ref; value:V.response }
  let configure net ~mono_clock ~deadline ~socket ~checkpoint_uid ~service_uid
      ~channel_gid ~issuer ~audience ~runner_id ~conversion =
    let configured = W.{issuer;audience;runner_id} in
    if not (W.valid_identity configured) || String.length conversion <> 32 then
      Error Refused
    else match Private_socket.checkpoint_channel ~checkpoint_uid ~service_uid ~channel_gid with
    | Error () -> Error Refused
    | Ok channel ->
      let exchange ~deadline request =
        let advance = match request with V.Inspect -> false | V.Commit _ -> true in
        match exchange_frame net mono_clock socket channel ~deadline ~advance
            ~path:(V.path request) ~body:(V.request_body ~conversion request) with
        | Error Refused -> Error Refused
        | Error Unavailable -> Error Unavailable
        | Error Unknown -> Error Unknown
        | Ok (_,body) -> (match V.response ~conversion body with
          | Some value when equal_digest value.key (W.Lanes.owner_key configured) -> Ok value
          | _ -> Error (if advance then Unknown else Unavailable)) in
      match exchange ~deadline V.Inspect with
      | Error error -> Error error
      | Ok _ -> Ok {identity=ref ();domain=Domain.self ();configured;exchange}
  let inspect t ~deadline =
    if Domain.self () <> t.domain then Error Refused
    else match t.exchange ~deadline V.Inspect with
    | Error error -> Error error
    | Ok value -> Ok {context=t.identity;value}
  let commit t ~deadline ~expected =
    if Domain.self () <> t.domain || expected.context != t.identity then Error Refused
    else match t.exchange ~deadline (V.Commit (expected.value.challenge,expected.value.owner)) with
    | Error error -> Error error
    | Ok value when value.converted && value.owner = expected.value.owner &&
        equal_digest value.challenge expected.value.challenge -> Ok {context=t.identity;value}
    | Ok _ -> Error Unknown
  let owner_facts observation = observation.value.owner
  let converted observation = observation.value.converted
  let same_lease left right = left.context == right.context &&
    equal_digest left.value.challenge right.value.challenge
end
