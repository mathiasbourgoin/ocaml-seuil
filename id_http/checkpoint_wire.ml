type snapshot = { floor : int64; digest : string }
type identity = { issuer : string; audience : string; runner_id : string }
type response = { identity : identity; snapshot : snapshot }
type request = Read | Advance of snapshot * string

let encode raw = Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet raw
let digest text =
  if String.length text <> 43 then None else
  match Base64.decode ~pad:false ~alphabet:Base64.uri_safe_alphabet text with
  | Ok raw when String.length raw = 32 && encode raw = text -> Some raw
  | _ -> None
let floor text =
  if text = "" || String.length text > 19 ||
     (String.length text > 1 && text.[0] = '0') ||
     not (String.for_all (function '0'..'9' -> true | _ -> false) text)
  then None else match Int64.of_string_opt text with
  | Some value when value >= 0L -> Some value
  | _ -> None
let exact keys fields =
  List.sort String.compare (List.map fst fields) = List.sort String.compare keys
let fields body = if String.length body > 1024 then None else String_fields.parse body
let snapshot fields = match List.assoc_opt "floor" fields, List.assoc_opt "digest" fields with
  | Some f, Some d -> (match floor f, digest d with
    | Some floor, Some digest -> Some {floor; digest}
    | _ -> None)
  | _ -> None
let request ~path body = match fields body with
  | Some [] when path = "/checkpoint/read" -> Some Read
  | Some fields when path = "/checkpoint/advance" && exact ["floor"; "digest"; "next_digest"] fields ->
    (match snapshot fields, List.assoc_opt "next_digest" fields with
    | Some expected, Some next when expected.floor < Int64.max_int ->
      Option.map (fun next -> Advance (expected, next)) (digest next)
    | _ -> None)
  | _ -> None
let response body = match fields body with
  | Some fields when exact ["issuer"; "audience"; "runner_id"; "floor"; "digest"] fields ->
    (match snapshot fields, List.assoc_opt "issuer" fields,
      List.assoc_opt "audience" fields, List.assoc_opt "runner_id" fields with
    | Some snapshot, Some issuer, Some audience, Some runner_id ->
      Some {identity={issuer; audience; runner_id}; snapshot}
    | _ -> None)
  | _ -> None
let json fields = Yojson.Safe.to_string (`Assoc (List.map (fun (k,v) -> k, `String v) fields))
let response_body identity s = json ["issuer",identity.issuer; "audience",identity.audience;
  "runner_id",identity.runner_id; "floor", Int64.to_string s.floor; "digest", encode s.digest]
let valid_identity identity =
  let field text = text<>"" && String.length text<=2048 &&
    String.for_all (fun c -> c<>'\000' && Char.code c<128) text in
  List.for_all field [identity.issuer;identity.audience;identity.runner_id] &&
  String.length (response_body identity {floor=Int64.max_int;digest=String.make 32 '\000'})<=1024
let request_body = function
  | Read -> "{}"
  | Advance (s, next) -> json ["floor", Int64.to_string s.floor;
      "digest", encode s.digest; "next_digest", encode next]
let values key headers = List.filter_map (fun (k,v) ->
  if String.lowercase_ascii k = key then Some v else None) headers
let length headers = match values "content-length" headers with
  | [raw] when raw <> "" && String.length raw <= 4 &&
      (String.length raw = 1 || raw.[0] <> '0') &&
      String.for_all (function '0'..'9' -> true | _ -> false) raw ->
    (match int_of_string_opt raw with Some n when n <= 1024 -> Some n | _ -> None)
  | _ -> None
let request_length ~version ~meth ~headers =
  if version <> `HTTP_1_1 || meth <> `POST ||
     values "host" headers <> ["seuil-checkpoint"] ||
     values "content-type" headers <> ["application/json"] ||
     values "transfer-encoding" headers <> [] ||
     (match values "connection" headers with [] | ["close"] -> false | _ -> true) ||
     not (List.for_all (fun (k,_) -> List.mem (String.lowercase_ascii k)
       ["host"; "content-type"; "content-length"; "connection"]) headers)
  then None else length headers
let response_length ~version ~headers =
  if version <> `HTTP_1_1 || values "content-type" headers <> ["application/json"] ||
     values "connection" headers <> ["close"] || values "cache-control" headers <> ["no-store"] ||
     values "transfer-encoding" headers <> [] ||
     not (List.for_all (fun (k,_) -> List.mem (String.lowercase_ascii k)
       ["content-type"; "content-length"; "connection"; "cache-control"]) headers)
  then None else length headers

module Lanes = struct
  type owner = { generation:int64; digest:string; max_lanes:int }
  type lane = { key:string; generation:int64; floor:int64; digest:string }
  type request = Read_owner | Advance_owner of owner * string |
    Read_lane of string * string | Advance_lane of string * snapshot * string * string
  type response = Owner of string * owner | Lane of lane
  let hash domain values = Digestif.SHA256.(to_raw_string(digest_string
    (domain ^ "\000" ^ Yojson.Safe.to_string(`List(List.map(fun value->`String value)values)))))
  let owner_key identity=hash "seuil-runner-lane-owner-key-v2"
    [identity.issuer;identity.audience;identity.runner_id]
  let owner_proof identity (owner:owner)=hash "seuil-checkpoint-lane-owner-proof-v2"
    [encode(owner_key identity);Int64.to_string owner.generation;encode owner.digest;
     string_of_int owner.max_lanes]
  let capacity value=match floor value with
    |Some value when value>=1L && value<=256L->Some(Int64.to_int value)|_->None
  let get name fields decode=Option.bind(List.assoc_opt name fields)decode
  let owner fields=match get "generation" fields floor,get "digest" fields digest,
    get "max_lanes" fields capacity with
    |Some generation,Some digest,Some max_lanes->Some {generation;digest;max_lanes}
    |_->None
  let request ~path body=match fields body with
    |Some [] when path="/checkpoint/v2/owner/read"->Some Read_owner
    |Some values when path="/checkpoint/v2/owner/advance" &&
      exact["generation";"digest";"max_lanes";"next_digest"]values->
      (match owner values,get "next_digest" values digest with
      |Some owner,Some next when owner.generation<Int64.max_int->Some(Advance_owner(owner,next))
      |_->None)
    |Some values when path="/checkpoint/v2/lane/read" && exact["owner";"lane_key"]values->
      (match get "owner" values digest,get "lane_key" values digest with
      |Some owner,Some key->Some(Read_lane(owner,key))|_->None)
    |Some values when path="/checkpoint/v2/lane/advance" &&
      exact["owner";"lane_key";"floor";"digest";"next_digest"]values->
      (match get "owner" values digest,get "lane_key" values digest,
        snapshot values,get "next_digest" values digest with
      |Some owner,Some key,Some expected,Some next when expected.floor<Int64.max_int->
        Some(Advance_lane(owner,expected,key,next))|_->None)
    |_->None
  let request_path=function
    |Read_owner->"/checkpoint/v2/owner/read"
    |Advance_owner _->"/checkpoint/v2/owner/advance"
    |Read_lane _->"/checkpoint/v2/lane/read"
    |Advance_lane _->"/checkpoint/v2/lane/advance"
  let request_body=function
    |Read_owner->"{}"
    |Advance_owner(owner,next)->json["generation",Int64.to_string owner.generation;
      "digest",encode owner.digest;"max_lanes",string_of_int owner.max_lanes;"next_digest",encode next]
    |Read_lane(owner,key)->json["owner",encode owner;"lane_key",encode key]
    |Advance_lane(owner,expected,key,next)->json["owner",encode owner;"lane_key",encode key;
      "floor",Int64.to_string expected.floor;"digest",encode expected.digest;"next_digest",encode next]
  let response body=match fields body with
    |Some values when exact["kind";"owner_key";"generation";"digest";"max_lanes"]values &&
      List.assoc_opt "kind" values=Some "owner-v2"->
      (match get "owner_key" values digest,owner values with
      |Some key,Some owner->Some(Owner(key,owner))|_->None)
    |Some values when exact["kind";"lane_key";"generation";"floor";"digest"]values &&
      List.assoc_opt "kind" values=Some "lane-v2"->
      (match get "lane_key" values digest,get "generation" values floor,snapshot values with
      |Some key,Some generation,Some snapshot when generation>0L->
        Some(Lane{key;generation;floor=snapshot.floor;digest=snapshot.digest})|_->None)
    |_->None
  let owner_body identity (owner:owner)=json["kind","owner-v2";"owner_key",encode(owner_key identity);
    "generation",Int64.to_string owner.generation;"digest",encode owner.digest;
    "max_lanes",string_of_int owner.max_lanes]
  let lane_body (lane:lane)=json["kind","lane-v2";"lane_key",encode lane.key;
    "generation",Int64.to_string lane.generation;"floor",Int64.to_string lane.floor;
    "digest",encode lane.digest]
end

module Custodied = struct
  let envelope ~conversion payload = json ["profile","custody-v3";
    "conversion",encode conversion;"payload",payload]
  let unpack ~conversion body = match fields body with
    |Some values when String.length conversion=32 &&
      exact ["profile";"conversion";"payload"] values &&
      List.assoc_opt "profile" values=Some "custody-v3" &&
      List.assoc_opt "conversion" values=Some(encode conversion)->
        List.assoc_opt "payload" values
    |_->None
  let request_path request =
    let old=Lanes.request_path request in
    "/checkpoint/v3/" ^ String.sub old 15 (String.length old-15)
  let request_body ~conversion request = envelope ~conversion (Lanes.request_body request)
  let request ~conversion ~path body =
    if not(String.starts_with ~prefix:"/checkpoint/v3/" path) then None else
    let old="/checkpoint/v2/" ^ String.sub path 15 (String.length path-15) in
    Option.bind(unpack ~conversion body)(Lanes.request ~path:old)
  let response_body ~conversion payload = envelope ~conversion payload
  let response ~conversion body = Option.bind(unpack ~conversion body)Lanes.response
end

module Cold = struct
  type request=Inspect|Commit of string * Lanes.owner
  type response={key:string;owner:Lanes.owner;challenge:string;converted:bool}
  let fields body=if String.length body>1024 then None
    else String_fields.parse ~max_fields:6 body
  let common ~conversion=["profile","custody-cold-v3";"conversion",encode conversion]
  let request_body ~conversion=function
    |Inspect->json(common ~conversion)
    |Commit(challenge,owner)->json(common ~conversion @ ["challenge",encode challenge;
      "generation",Int64.to_string owner.generation;"digest",encode owner.digest;
      "max_lanes",string_of_int owner.max_lanes])
  let path=function Inspect->"/checkpoint/v3/cold/inspect"|Commit _->"/checkpoint/v3/cold/commit"
  let common_matches ~conversion values=String.length conversion=32 &&
    List.assoc_opt "profile" values=Some "custody-cold-v3" &&
    List.assoc_opt "conversion" values=Some(encode conversion)
  let request ~conversion ~path body=match fields body with
    |Some values when common_matches ~conversion values->
      if path="/checkpoint/v3/cold/inspect" && exact["profile";"conversion"]values then Some Inspect
      else if path="/checkpoint/v3/cold/commit" &&
        exact["profile";"conversion";"challenge";"generation";"digest";"max_lanes"]values then
        (match Option.bind(List.assoc_opt "challenge" values)digest,Lanes.owner values with
        |Some challenge,Some owner->Some(Commit(challenge,owner))|_->None)
      else None
    |_->None
  let response_body ~identity ~conversion ~challenge ~converted owner=
    json(common ~conversion @ ["challenge",encode challenge;
      "version",(if converted then "3" else "2");"payload",Lanes.owner_body identity owner])
  let response ~conversion body=match fields body with
    |Some values when common_matches ~conversion values &&
      exact["profile";"conversion";"challenge";"version";"payload"]values->
      (match Option.bind(List.assoc_opt "challenge" values)digest,
        List.assoc_opt "version" values,
        Option.bind(List.assoc_opt "payload" values)Lanes.response with
      |Some challenge,Some("2"|"3" as version),Some(Lanes.Owner(key,owner))->
        Some{key;owner;challenge;converted=version="3"}
      |_->None)
    |_->None
end

module Retirement = struct
  type frontier = { sequence : int64; digest : string }
  type target = { key : string; retained : bool; floor : int64; digest : string }
  type commit = {
    challenge : string;
    owner : Lanes.owner;
    frontier : frontier;
    target : target;
    local : target;
    nonce : string;
    operation : string;
    next_digest : string;
  }
  type pair={pair_challenge:string;pair_operation:string;pair_frontier:frontier;
    pair_key:string;pair_identity:string;pair_owner:Lanes.owner;pair_activation_lease:string}
  type request = Inspect of string | History of string | Commit of commit | Pair of pair
  type response = { owner_key:string; owner:Lanes.owner; challenge:string;
    frontier:frontier; target:target; paired:bool }

  let initial_pair_commitment ~identity ~conversion (owner:Lanes.owner) =
    Digestif.SHA256.(to_raw_string(digest_string
      (json ["kind","seuil-retirement-initial-pair-v4";
        "identity",encode(Lanes.owner_key identity);"conversion",encode conversion;
        "generation",Int64.to_string owner.generation;"digest",encode owner.digest;
        "max_lanes",string_of_int owner.max_lanes])))

  let common ~conversion = ["profile", "retirement-cold-v4";
    "conversion", encode conversion]
  let frontier_fields (frontier : frontier) =
    ["sequence", Int64.to_string frontier.sequence;
     "frontier", encode frontier.digest]
  let target_fields (target:target) =
    ["lane_key",encode target.key;"retained",(if target.retained then "1" else "0");
     "floor",Int64.to_string target.floor;"lane_digest",encode target.digest]
  let response_body ~identity ~conversion (response:response) =
    json (common ~conversion @ ["challenge",encode response.challenge;
      "facts",json ["owner_key",encode(Lanes.owner_key identity);
        "owner",json ["generation",Int64.to_string response.owner.generation;
          "digest",encode response.owner.digest;
          "max_lanes",string_of_int response.owner.max_lanes];
        "frontier",json(frontier_fields response.frontier);
        "target",json(target_fields response.target);
        "paired",(if response.paired then "1" else "0")]])
  let response ~conversion body =
    let get name values decode=Option.bind(List.assoc_opt name values)decode in
    if String.length conversion<>32 || String.length body>1024 then None else
    match String_fields.parse ~max_fields:4 body with
    |Some values when exact ["profile";"conversion";"challenge";"facts"] values &&
      List.assoc_opt "profile" values=Some "retirement-cold-v4" &&
      List.assoc_opt "conversion" values=Some(encode conversion)->
      (match get "challenge" values digest,
        get "facts" values (String_fields.parse ~max_fields:5) with
      |Some challenge,Some facts when exact ["owner_key";"owner";"frontier";"target";"paired"] facts ->
        (match get "owner_key" facts digest,
          get "owner" facts (String_fields.parse ~max_fields:3),
          get "frontier" facts (String_fields.parse ~max_fields:2),
          get "target" facts (String_fields.parse ~max_fields:4),
          List.assoc_opt "paired" facts with
        |Some owner_key,Some owner,Some frontier,Some target,Some("0"|"1" as paired)
          when exact ["generation";"digest";"max_lanes"] owner &&
            exact ["sequence";"frontier"] frontier &&
            exact ["lane_key";"retained";"floor";"lane_digest"] target ->
          (match Lanes.owner owner,get "sequence" frontier floor,
            get "frontier" frontier digest,get "lane_key" target digest,
            List.assoc_opt "retained" target,get "floor" target floor,
            get "lane_digest" target digest with
          |Some owner,Some sequence,Some frontier_digest,Some key,
            Some("0"|"1" as retained),Some floor,Some lane_digest
            when retained="1" || (floor=0L && lane_digest=String.make 32 '\000')->
            Some{owner_key;owner;challenge;frontier={sequence;digest=frontier_digest};
              target={key;retained=retained="1";floor;digest=lane_digest};paired=paired="1"}
          |_->None)
        |_->None)
      |_->None)
    |_->None
  let path = function
    | Inspect _ -> "/checkpoint/v4/cold/retirement/inspect"
    | Commit _ -> "/checkpoint/v4/cold/retirement/commit"
    | Pair _ -> "/checkpoint/v4/cold/retirement/pair"
    | History _ -> "/checkpoint/v4/cold/retirement/history"
  let request_body ~conversion request =
    let payload = match request with
      | Inspect key | History key -> ["lane_key", encode key]
      | Pair pair ->
        ["challenge",encode pair.pair_challenge;"operation",encode pair.pair_operation;
         "lane_key",encode pair.pair_key;"proof",json [
           "identity",encode pair.pair_identity;
           "activation_lease",encode pair.pair_activation_lease;
           "owner",json ["generation",Int64.to_string pair.pair_owner.generation;
             "digest",encode pair.pair_owner.digest;"max_lanes",string_of_int pair.pair_owner.max_lanes];
           "frontier",json(frontier_fields pair.pair_frontier)]]
      | Commit commit ->
        ["challenge", encode commit.challenge;
         "operation", encode commit.operation;
         "next_frontier", encode commit.next_digest;
         "expected", json [
           "owner", json ["generation", Int64.to_string commit.owner.generation;
             "digest", encode commit.owner.digest;
             "max_lanes", string_of_int commit.owner.max_lanes];
           "frontier", json (frontier_fields commit.frontier);
           "target", json (target_fields commit.target);
           "local",json(target_fields commit.local);
           "nonce",encode commit.nonce]]
    in
    json (common ~conversion @ payload)
  let request ~conversion ~path body =
    let get name values decode = Option.bind (List.assoc_opt name values) decode in
    let frontier values = match get "sequence" values floor,
      get "frontier" values digest with
      | Some sequence, Some digest -> Some {sequence; digest}
      | _ -> None in
    let target values = match get "lane_key" values digest,
      List.assoc_opt "retained" values, get "floor" values floor,
      get "lane_digest" values digest with
      | Some key, Some ("0" | "1" as retained), Some floor, Some digest
        when (retained = "1" || (floor = 0L && digest = String.make 32 '\000')) ->
        Some {key; retained = retained = "1"; floor; digest}
      | _ -> None in
    let parsed = if String.length body > 1024 then None else
      String_fields.parse ~max_fields:7 body in
    match parsed with
    | Some values when String.length conversion = 32 &&
      List.assoc_opt "profile" values = Some "retirement-cold-v4" &&
      List.assoc_opt "conversion" values = Some (encode conversion) ->
      if path = "/checkpoint/v4/cold/retirement/inspect" &&
        exact ["profile"; "conversion"; "lane_key"] values then
        Option.map (fun key -> Inspect key) (get "lane_key" values digest)
      else if path = "/checkpoint/v4/cold/retirement/history" &&
        exact ["profile"; "conversion"; "lane_key"] values then
        Option.map (fun key -> History key) (get "lane_key" values digest)
      else if path = "/checkpoint/v4/cold/retirement/pair" &&
        exact ["profile";"conversion";"challenge";"operation";"lane_key";"proof"] values then
        (match get "challenge" values digest,get "operation" values digest,
          get "lane_key" values digest,get "proof" values(String_fields.parse ~max_fields:4) with
        |Some pair_challenge,Some pair_operation,Some pair_key,Some proof
          when exact ["identity";"activation_lease";"owner";"frontier"] proof ->
          (match get "identity" proof digest,get "activation_lease" proof digest,
            get "owner" proof(String_fields.parse ~max_fields:3),
            get "frontier" proof(String_fields.parse ~max_fields:2) with
          |Some pair_identity,Some pair_activation_lease,Some owner,Some frontier_values
            when exact ["generation";"digest";"max_lanes"] owner &&
              exact ["sequence";"frontier"] frontier_values ->
            (match Lanes.owner owner,frontier frontier_values with
            |Some pair_owner,Some pair_frontier when pair_frontier.sequence>0L ||
              (pair_frontier.sequence=0L && pair_frontier.digest=String.make 32 '\000' &&
               pair_key=String.make 32 '\000')->
              Some(Pair{pair_challenge;pair_operation;pair_key;pair_identity;
                pair_activation_lease;pair_owner;pair_frontier})
            |_->None)
          |_->None)
        |_->None)
      else if path = "/checkpoint/v4/cold/retirement/commit" &&
        exact ["profile"; "conversion"; "challenge"; "operation";
          "next_frontier"; "expected"] values then
        let expected = get "expected" values (String_fields.parse ~max_fields:5) in
        let decode_expected = function
          | Some expected when exact ["owner"; "frontier"; "target"; "local"; "nonce"] expected ->
            let owner = get "owner" expected (String_fields.parse ~max_fields:3) in
            let frontier_values = get "frontier" expected (String_fields.parse ~max_fields:2) in
            let target_values = get "target" expected (String_fields.parse ~max_fields:4) in
            let local_values = get "local" expected (String_fields.parse ~max_fields:4) in
            let nonce=get "nonce" expected (fun text->
              if String.length text<>22 then None else
              match Base64.decode ~pad:false ~alphabet:Base64.uri_safe_alphabet text with
              |Ok raw when String.length raw=16 && encode raw=text->Some raw|_->None) in
            (match owner, frontier_values, target_values, local_values, nonce with
            | Some owner, Some frontier_values, Some target_values, Some local_values, Some nonce when
              exact ["generation"; "digest"; "max_lanes"] owner &&
              exact ["sequence"; "frontier"] frontier_values &&
              exact ["lane_key"; "retained"; "floor"; "lane_digest"] target_values &&
              exact ["lane_key"; "retained"; "floor"; "lane_digest"] local_values ->
              (match Lanes.owner owner, frontier frontier_values, target target_values, target local_values with
              | Some owner, Some frontier, Some target, Some local when local.key=target.key &&
                (local.retained || target.retained) -> Some (owner, frontier, target, local, nonce)
              | _ -> None)
            | _ -> None)
          | _ -> None in
        (match get "challenge" values digest, get "operation" values digest,
          get "next_frontier" values digest, decode_expected expected with
        | Some challenge, Some operation, Some next_digest,
          Some (owner, frontier, target, local, nonce) when frontier.sequence < Int64.max_int ->
          Some (Commit {challenge; operation; next_digest; owner; frontier; target; local; nonce})
        | _ -> None)
      else None
    | _ -> None
end

module RuntimeRetirement = struct
  type proof = { identity:string; owner:Lanes.owner; prepared:bool;
    frontier:Retirement.frontier; challenge:string; activation_lease:string }
  type request=Ready|Operation of proof * Lanes.request
  let readiness_body ~conversion=json["profile","retirement-v4";
    "conversion",encode conversion;"payload","ready"]
  let proof_body proof = json ["identity",encode proof.identity;
    "owner",json["generation",Int64.to_string proof.owner.generation;
      "digest",encode proof.owner.digest;"max_lanes",string_of_int proof.owner.max_lanes];
    "phase",(if proof.prepared then "prepared" else "active");
    "frontier",json["sequence",Int64.to_string proof.frontier.sequence;
      "digest",encode proof.frontier.digest];
    "challenge",encode proof.challenge;"activation_lease",encode proof.activation_lease]
  let parse_proof body = match
    (if String.length body>1024 then None else String_fields.parse ~max_fields:6 body) with
    |Some values when exact["identity";"owner";"phase";"frontier";"challenge";"activation_lease"]values ->
      let get name decode=Option.bind(List.assoc_opt name values)decode in
      let owner body=match fields body with
        |Some values when exact["generation";"digest";"max_lanes"]values->Lanes.owner values
        |_->None in
      let frontier body=match fields body with
        |Some values when exact["sequence";"digest"]values->
          (match Lanes.get "sequence" values floor,Lanes.get "digest" values digest with
          |Some sequence,Some digest->Some Retirement.{sequence;digest}|_->None)
        |_->None in
      (match get "identity" digest,get "owner" owner,get "frontier" frontier,
        get "challenge" digest,get "activation_lease" digest,List.assoc_opt "phase" values with
      |Some identity,Some owner,Some frontier,Some challenge,Some activation_lease,Some phase
        when phase="active" || phase="prepared" ->
        Some{identity;owner;frontier;challenge;activation_lease;prepared=phase="prepared"}
      |_->None)
    |_->None
  let envelope ~conversion proof payload=json["profile","retirement-v4";
    "conversion",encode conversion;"proof",proof_body proof;"payload",payload]
  let unpack ~conversion body=match fields body with
    |Some values when String.length conversion=32 &&
      exact["profile";"conversion";"proof";"payload"]values &&
      List.assoc_opt "profile" values=Some "retirement-v4" &&
      List.assoc_opt "conversion" values=Some(encode conversion)->
      (match Option.bind(List.assoc_opt "proof" values)parse_proof,
        List.assoc_opt "payload" values with
      |Some proof,Some payload->Some(proof,payload)|_->None)
    |_->None
  let request_path request=let old=Lanes.request_path request in
    "/checkpoint/v4/" ^ String.sub old 15 (String.length old-15)
  let request_body ~conversion proof request=envelope ~conversion proof(Lanes.request_body request)
  let request ~conversion ~path body=
    if path="/checkpoint/v4/ready" && body=readiness_body ~conversion
      && String.length conversion=32 then Some Ready else
    if not(String.starts_with ~prefix:"/checkpoint/v4/" path)then None else
    let old="/checkpoint/v2/" ^ String.sub path 15 (String.length path-15) in
    match unpack ~conversion body with
    |Some(proof,payload)->Option.map(fun request->Operation(proof,request))(Lanes.request ~path:old payload)
    |_->None
  let response_body ~conversion proof payload=envelope ~conversion proof payload
  let response ~conversion body=match unpack ~conversion body with
    |Some(proof,payload)->Option.map(fun response->proof,response)(Lanes.response payload)
    |_->None
end
