package scriptjob

// An explicit CRON_TZ may differ from the device time zone the extension
// receives from Foundation. The app bundle has no Go installation to consult.
import _ "time/tzdata"
