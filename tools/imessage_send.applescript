-- Gửi 1 tin iMessage. argv: <TO|SELF> <nội dung>
-- TO=SELF: lấy handle iCloud đang login trên Mac (Mac + iPhone cùng Apple ID).
on run argv
    if (count of argv) < 2 then error "usage: imessage_send.applescript TO|SELF message"
    set dest to item 1 of argv
    set bodyText to item 2 of argv
    tell application "Messages"
        set destAddr to my resolveDestination(dest)
        try
            set targetService to 1st account whose service type = iMessage
            set targetBuddy to participant destAddr of targetService
            send bodyText to targetBuddy
        on error
            set targetService to 1st service whose service type is iMessage
            set targetBuddy to buddy destAddr of targetService
            send bodyText to targetBuddy
        end try
    end tell
    return destAddr
end run

on resolveDestination(dest)
    set u to my upperText(dest)
    if u is "SELF" or u is "ICLOUD" or u is "ME" or u is "SAME" then
        return my ownHandle()
    end if
    return dest
end resolveDestination

on ownHandle()
    tell application "Messages"
        try
            set acc to 1st account whose service type = iMessage
            return my stripServicePrefix(id of acc as text)
        on error
            try
                set svc to 1st service whose service type is iMessage
                return my stripServicePrefix(id of svc as text)
            on error errMsg
                error "Messages chưa đăng nhập iMessage: " & errMsg
            end try
        end try
    end tell
end ownHandle

on stripServicePrefix(raw)
    -- id thường dạng E:name@icloud.com hoặc P:+84...
    if (length of raw) > 2 and (character 2 of raw is ":") then
        return text 3 thru -1 of raw
    end if
    return raw
end stripServicePrefix

on upperText(s)
    set t to s as text
    considering case
        set u to do shell script "printf %s " & quoted form of t & " | tr '[:lower:]' '[:upper:]'"
    end considering
    return u
end upperText
