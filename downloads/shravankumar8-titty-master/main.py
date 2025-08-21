# from dotenv import load_dotenv
# from portia import Config, Portia, PortiaToolRegistry
# from portia.cli import CLIExecutionHooks

load_dotenv()

config = Config.from_default()
portia = Portia(
  config=config,
  tools=PortiaToolRegistry(config),
  execution_hooks=CLIExecutionHooks(),

)


available_result=portia.run({
  "description": "Schema for checking Google Calendar availability.",
  "properties": {
    "start_time": {
      "anyOf": [
        {
          "format": "date-time",
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "default": null,
      "description": "Start time to check availability in ISO format, e.g 2024-09-20T20:00:00. Do not include the timezone in this field.",
      "title": "Start Time"
    },
    "end_time": {
      "anyOf": [
        {
          "format": "date-time",
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "default": null,
      "description": "End time to check availability in ISO format, can be omitted e.g 2024-09-20T20:00:00. Do not include the timezone in this field.",
      "title": "End Time"
    },
    "day": {
      "anyOf": [
        {
          "format": "date-time",
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "default": null,
      "description": "The day to check availability for in ISO format, e.g 2024-09-20.",
      "title": "Day"
    }
  },
  "title": "GoogleCalendarCheckAvailabilitySchema",
  "type": "object"
})
print(f"Result: {availability_result.summary}")
