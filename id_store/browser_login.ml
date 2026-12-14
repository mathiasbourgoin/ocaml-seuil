module Make (Dependencies : Local_login.DEPENDENCIES) = struct
  include Local_login.Make (Dependencies)
end
