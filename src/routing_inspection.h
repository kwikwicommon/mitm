/* ForceSniff MITM runtime inspection ABI. Returned strings use FreeCString. */
#ifndef FORCESNIFF_ROUTING_INSPECTION_H
#define FORCESNIFF_ROUTING_INSPECTION_H
char *InspectNetworkRoutingRulesJSON(char *rules_json);
void FreeCString(char *value);
#endif
